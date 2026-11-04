// Диагностика зависаний интерфейса (docs/07-configuration.md, «Зависания интерфейса»): приложение само пишет в свой
// журнал, когда интерфейс стоял дольше порога, — с экраном, последним действием и счётчиками. Источников три:
//   кадр — FrameTiming (от сигнала кадра до конца растеризации): долгая сборка, растеризация или занятый Dart;
//   цикл событий Dart — таймер раз в [JankWatch.lagTick] опоздал: UI-изолят был занят, даже если кадров не было
//     (нажатие, на которое ничего не происходит);
//   главный поток Android — MainActivity и мосты Pigeon без TaskQueue (MainThreadWatch.kt): Dart свободен, но касания и
//     сигналы кадров не приходят.
// В журнал — только длительности, имена экранов (типы виджетов) и названия действий: адресов, ссылок, имён пакетов и
// данных пользователя здесь нет.

import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/widgets.dart';

import '../log.dart';

/// Откуда известно о зависании.
enum StallKind {
  /// Кадр интерфейса (FrameTiming): от сигнала кадра до конца растеризации.
  frame('frame'),

  /// Цикл событий Dart (UI-изолят): таймер слежения опоздал.
  dart('dart event loop'),

  /// Главный поток Android (MainThreadWatch.kt).
  android('android main thread');

  const StallKind(this.label);

  final String label;
}

/// Какой экран сверху: стек маршрутов главного навигатора (MaterialApp.navigatorObservers). Имя экрана — имя маршрута,
/// иначе тип первого виджета маршрута с окончанием `Screen`, `Sheet` или `Dialog` (корневой маршрут показывает вход,
/// настройку устройства или главный экран — поэтому имя берётся в момент зависания, а не при открытии), иначе тип
/// маршрута. Имена типов — из сборки без `--obfuscate` (docs/04); с ней они станут бессмысленными, и это видно.
class ScreenTracker extends NavigatorObserver {
  ScreenTracker({this.onAction});

  /// Открытие и закрытие экранов — «последнее действие» ([JankWatch.noteAction]).
  void Function(String action)? onAction;

  final _stack = <Route<dynamic>>[];

  /// Сколько маршрутов в стеке.
  int get depth => _stack.length;

  /// Сколько элементов дерева смотреть в поисках экрана, не больше (имя экрана ищется только при зависании).
  static const searchLimit = 400;

  static const _suffixes = ['Screen', 'Sheet', 'Dialog'];

  /// Обёртки Flutter с теми же окончаниями вокруг содержимого маршрута: их не называем, ищем глубже.
  static const _frameworkWrappers = {
    'DisplayFeatureSubScreen',
    'BottomSheet',
    '_ModalBottomSheet',
    '_StandardBottomSheet',
    'DraggableScrollableSheet',
  };

  @override
  void didPush(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _stack.add(route);
    if (previousRoute != null) onAction?.call('open ${_kind(route)}');
  }

  @override
  void didPop(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _stack.remove(route);
    onAction?.call('close ${_kind(route)}');
  }

  @override
  void didRemove(Route<dynamic> route, Route<dynamic>? previousRoute) =>
      _stack.remove(route);

  @override
  void didReplace({Route<dynamic>? newRoute, Route<dynamic>? oldRoute}) {
    final i = oldRoute == null ? -1 : _stack.indexOf(oldRoute);
    if (newRoute == null) {
      if (i >= 0) _stack.removeAt(i);
    } else if (i >= 0) {
      _stack[i] = newRoute;
    } else {
      _stack.add(newRoute);
    }
  }

  static String _kind(Route<dynamic> r) =>
      r is PopupRoute ? 'a dialog or sheet' : 'a screen';

  /// Экран сверху; стек пуст — `no screen`.
  String current() {
    if (_stack.isEmpty) return 'no screen';
    final top = _stack.last;
    final name = top.settings.name;
    if (name != null && name != '/') return name;
    final found = top is ModalRoute ? _screenIn(top) : null;
    if (found != null) return found;
    final t = top.runtimeType.toString();
    final generic = t.indexOf('<');
    return generic < 0 ? t : t.substring(0, generic);
  }

  static String? _screenIn(ModalRoute<dynamic> route) {
    final ctx = route.subtreeContext;
    if (ctx == null || !ctx.mounted) return null;
    var seen = 0;
    String? found;
    final queue = <Element>[];
    ctx.visitChildElements(queue.add);
    // В ширину: экран маршрута ближе к его корню, чем вложенные диалоги и плашки.
    while (queue.isNotEmpty && found == null && seen < searchLimit) {
      final e = queue.removeAt(0);
      seen++;
      final t = e.widget.runtimeType.toString();
      if (_suffixes.any(t.endsWith) && !_frameworkWrappers.contains(t)) {
        found = t;
      } else {
        e.visitChildElements(queue.add);
      }
    }
    return found;
  }
}

/// Слежение за зависаниями интерфейса: что считается зависанием ([threshold]), как часто пишется строка ([logEvery]),
/// счётчики за запуск. Включается в main.dart ([start]); тесты подают события сами ([onFrames], [onEventLoopLag],
/// [onMainThreadStall]).
class JankWatch {
  JankWatch({
    required this.log,
    required this.screens,
    DateTime Function()? now,
    this.threshold = defaultThreshold,
    this.logEvery = defaultLogEvery,
  }) : _now = now ?? DateTime.now {
    screens.onAction = noteAction;
  }

  /// Порог зависания: кадр, опоздание цикла событий Dart или занятость главного потока Android от 250 мс. Кадр — 16 мс
  /// при 60 Гц; 250 мс — это уже заметная остановка, а не подёргивание прокрутки (те не пишутся, чтобы журнал не
  /// заполнили сотни строк).
  static const defaultThreshold = Duration(milliseconds: 250);

  /// Не чаще одной строки за 10 с; остальные зависания за это время — одной строкой-сводкой с числом и самым долгим.
  static const defaultLogEvery = Duration(seconds: 10);

  /// Шаг таймера цикла событий Dart и задачи главного потока Android. Зависание короче [threshold] не видно, а от
  /// [threshold] — видно всегда (оно перекрывает срок хотя бы одного тика).
  static const lagTick = Duration(milliseconds: 100);

  final AppLog log;
  final ScreenTracker screens;
  final Duration threshold;
  final Duration logEvery;
  final DateTime Function() _now;

  final _totals = {for (final k in StallKind.values) k: 0};
  DateTime? _lastLine;

  /// Зависания после последней строки: число, самое долгое (с видом и экраном).
  int _pending = 0;
  ({StallKind kind, Duration took, String screen})? _pendingMax;
  Timer? _flush;

  String? _action;
  DateTime? _actionAt;
  String? _event;
  DateTime? _eventAt;

  Timer? _lag;
  final _lagClock = Stopwatch();
  Duration? _lagLast;
  AppLifecycleListener? _lifecycle;
  bool _moved = false;
  Offset? _downAt;

  /// Всего зависаний за запуск по видам.
  Map<StallKind, int> get totals => Map.unmodifiable(_totals);

  /// Подписки на кадры, касания, жизненный цикл и таймер цикла событий; значения — строкой в журнал.
  void start() {
    SchedulerBinding.instance.addTimingsCallback(onFrames);
    GestureBinding.instance.pointerRouter.addGlobalRoute(_onPointer);
    _lifecycle = AppLifecycleListener(onStateChange: _onLifecycle);
    _startLag();
    log.info(
      'ui stall watch: a stall is from ${threshold.inMilliseconds} ms (frames, the dart event loop and the android '
      'main thread, both checked every ${lagTick.inMilliseconds} ms while the app is on screen); at most one line per '
      '${logEvery.inSeconds} s, the rest as a summary (default)',
    );
  }

  /// Последнее действие пользователя (касание, прокрутка, открытие и закрытие экрана, возврат в приложение) — в строку
  /// зависания. Только постоянные названия: без адресов, ссылок и имён пакетов.
  void noteAction(String action) {
    _action = action;
    _actionAt = _now();
  }

  /// Последнее событие приложения (состояние и лента службы, обновление аккаунта) — отдельно от действия: события
  /// службы приходят до четырёх раз в секунду и вытесняли бы касание. Те же правила текста, что у [noteAction].
  void noteEvent(String event) {
    _event = event;
    _eventAt = _now();
  }

  /// Экран сверху, последнее действие и событие — для строк зависаний из других источников (слежение за главным потоком
  /// Windows, platform/windows/main_thread_watch.dart): тот же вид, что в строке `ui stall`.
  String context() {
    final now = _now();
    return 'on ${screens.current()} (${screens.depth} route(s)), last action: ${_ago(_action, _actionAt, now)}, '
        'last event: ${_ago(_event, _eventAt, now)}';
  }

  /// Кадры от движка (пачками, не реже раза в секунду): кадр от [threshold] — зависание.
  void onFrames(List<FrameTiming> timings) {
    for (final t in timings) {
      final took = t.totalSpan;
      if (took < threshold) continue;
      _record(
        StallKind.frame,
        took,
        'wait ${t.vsyncOverhead.inMilliseconds} ms, build ${t.buildDuration.inMilliseconds} ms, '
        'raster ${t.rasterDuration.inMilliseconds} ms',
      );
    }
  }

  /// Таймер цикла событий Dart опоздал на [late] (от [threshold] — зависание UI-изолята).
  void onEventLoopLag(Duration late) {
    if (late >= threshold) _record(StallKind.dart, late, null);
  }

  /// Главный поток Android был занят [took] (от порога Kotlin, тот же [threshold]).
  void onMainThreadStall(Duration took) =>
      _record(StallKind.android, took, null);

  /// Сводка зависаний после последней строки — в журнал сейчас (уход приложения в фон, конец окна [logEvery]).
  void flush() {
    _flush?.cancel();
    _flush = null;
    final max = _pendingMax;
    if (_pending == 0 || max == null) return;
    log.warn(
      'ui stall: $_pending more in the last ${logEvery.inSeconds} s, the longest ${max.kind.label} '
      '${max.took.inMilliseconds} ms on ${max.screen}; ${_totalsText()}',
      fold: false,
    );
    // Время последней полной строки не меняется: следующее зависание после окна снова пишется полностью.
    _pending = 0;
    _pendingMax = null;
  }

  void _record(StallKind kind, Duration took, String? detail) {
    _totals[kind] = _totals[kind]! + 1;
    final now = _now();
    final screen = screens.current();
    final last = _lastLine;
    if (last != null && now.difference(last) < logEvery) {
      _pending++;
      final max = _pendingMax;
      if (max == null || took > max.took) {
        _pendingMax = (kind: kind, took: took, screen: screen);
      }
      _flush ??= Timer(logEvery - now.difference(last), flush);
      return;
    }
    _lastLine = now;
    log.warn(
      'ui stall: ${kind.label} ${took.inMilliseconds} ms${detail == null ? '' : ' ($detail)'} on $screen '
      '(${screens.depth} route(s)), last action: ${_ago(_action, _actionAt, now)}, '
      'last event: ${_ago(_event, _eventAt, now)}; ${_totalsText()}',
      fold: false,
    );
  }

  static String _ago(String? what, DateTime? at, DateTime now) {
    if (what == null || at == null) return 'none';
    final ms = now.difference(at).inMilliseconds;
    return '$what ${(ms / 1000).toStringAsFixed(1)} s earlier';
  }

  String _totalsText() {
    final all = _totals.values.fold(0, (a, b) => a + b);
    return 'total $all (${[for (final k in StallKind.values) '${k.label} ${_totals[k]}'].join(', ')})';
  }

  void _onPointer(PointerEvent e) {
    switch (e) {
      case PointerDownEvent():
        _moved = false;
        _downAt = e.position;
      case PointerMoveEvent():
        final d = _downAt;
        if (d != null && (e.position - d).distance > kTouchSlop) _moved = true;
      case PointerUpEvent():
        noteAction(_moved ? 'drag' : 'tap');
      default:
    }
  }

  void _onLifecycle(AppLifecycleState s) {
    if (s == AppLifecycleState.resumed) {
      noteAction('app resumed');
      _startLag();
    } else {
      // В фоне таймеры стоят, и опоздание было бы не зависанием; сводка — в журнал до ухода.
      _stopLag();
      flush();
    }
  }

  void _startLag() {
    _stopLag();
    _lagClock
      ..reset()
      ..start();
    _lagLast = Duration.zero;
    _lag = Timer.periodic(lagTick, (_) {
      final now = _lagClock.elapsed;
      final prev = _lagLast ?? now;
      _lagLast = now;
      onEventLoopLag(now - prev - lagTick);
    });
  }

  void _stopLag() {
    _lag?.cancel();
    _lag = null;
    _lagClock.stop();
    _lagLast = null;
  }

  /// Отписка (тесты).
  void stop() {
    _stopLag();
    _flush?.cancel();
    _lifecycle?.dispose();
    _lifecycle = null;
    SchedulerBinding.instance.removeTimingsCallback(onFrames);
    GestureBinding.instance.pointerRouter.removeGlobalRoute(_onPointer);
  }
}
