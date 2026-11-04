// Слежение за главным потоком интерфейса Windows (W3; docs/07, «Зависания интерфейса»; docs/08, «Трей, автозапуск и
// уведомления (W3)»). Главный поток Tayra.exe — цикл сообщений окна раннера (app/windows/runner/main.cpp): в нём же
// идут окно, трей, мосты Pigeon и (в Flutter 3.47) Dart. Раннер отмечает пульс главного потока таймером окна раз в
// [MainThreadWatchdog.beatEvery] (WM_TIMER, ui_heartbeat.cpp) и помнит, какое сообщение окна он сейчас обрабатывает.
// Пульс читает отдельный изолят Dart раз в [MainThreadWatchdog.checkEvery]: он работает в своём потоке и видит
// остановку, даже когда главный поток стоит. Нет пульса [MainThreadWatchdog.threshold] и дольше — зависание: строка
// журнала с длительностью и местом (сообщение окна и класс окна), без падения приложения.
//
// Стек главного потока не снимается: для этого поток пришлось бы останавливать (SuspendThread) из другого потока, а
// остановленный посреди загрузчика или кучи поток может заблокировать и того, кто снимает стек. Место — сообщение окна,
// которое обрабатывалось, когда пульс пропал; этого хватает, чтобы отличить Dart и Flutter (окно FLUTTERVIEW, задачи
// движка) от окна раннера, трея и меню.

import 'dart:async';
import 'dart:ffi';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import '../../diag/jank_watch.dart';
import '../../log.dart';

/// Что увидело слежение.
sealed class MainThreadEvent {
  const MainThreadEvent(this.place);

  /// Где стоял главный поток: сообщение окна и класс окна (ui_heartbeat.cpp, TayraUiPlace).
  final String place;
}

/// Пульса нет [stalledFor] — главный поток стоит (строка пишется сразу, ещё до конца остановки).
class MainThreadStallStarted extends MainThreadEvent {
  const MainThreadStallStarted(this.stalledFor, super.place);

  final Duration stalledFor;
}

/// Пульс вернулся: главный поток стоял [took].
class MainThreadStallEnded extends MainThreadEvent {
  const MainThreadStallEnded(this.took, super.place);

  final Duration took;
}

/// Логика слежения без потоков и FFI (тесты — с поддельными часами и пульсом, test/windows_main_thread_watch_test.dart):
/// [check] зовут раз в [checkEvery].
class MainThreadWatchdog {
  MainThreadWatchdog({
    required this.clock,
    required this.beat,
    required this.place,
    required this.onEvent,
    this.threshold = defaultThreshold,
  });

  /// Порог зависания главного потока: 2 с без пульса. Короткие остановки (от 250 мс) уже видит [JankWatch] по кадрам и
  /// циклу событий Dart; здесь — остановки, при которых окно не отвечает (Windows пишет «Не отвечает» через 5 с).
  static const defaultThreshold = Duration(seconds: 2);

  /// Шаг проверки пульса в изоляте слежения.
  static const checkEvery = Duration(milliseconds: 250);

  /// Шаг пульса главного потока (таймер окна раннера, kHeartbeatMs в ui_heartbeat.h — то же значение).
  static const beatEvery = Duration(milliseconds: 250);

  /// Монотонное время (Stopwatch изолята).
  final Duration Function() clock;

  /// Счётчик пульса главного потока.
  final int Function() beat;

  /// Где стоит главный поток сейчас.
  final String Function() place;

  final void Function(MainThreadEvent e) onEvent;
  final Duration threshold;

  int? _beat;
  Duration? _beatAt;
  Duration? _lastCheck;
  String? _stalledPlace;

  /// Проверка. Сама проверка опоздала на [threshold] и больше (компьютер спал, процесс останавливал отладчик) — это не
  /// зависание главного потока: отсчёт начинается заново.
  void check() {
    final now = clock();
    final b = beat();
    final last = _lastCheck;
    _lastCheck = now;
    if (last == null || now - last >= threshold) {
      _beat = b;
      _beatAt = now;
      _stalledPlace = null;
      return;
    }
    if (b != _beat) {
      final stalled = _stalledPlace;
      if (stalled != null) {
        onEvent(MainThreadStallEnded(now - _beatAt!, stalled));
      }
      _beat = b;
      _beatAt = now;
      _stalledPlace = null;
      return;
    }
    final age = now - _beatAt!;
    if (_stalledPlace == null && age >= threshold) {
      final p = place();
      _stalledPlace = p;
      onEvent(MainThreadStallStarted(age, p));
    }
  }
}

/// Строка журнала о слежении при запуске (значения по умолчанию видны).
String mainThreadWatchLine() =>
    'windows main thread watch: a stall is ${MainThreadWatchdog.defaultThreshold.inMilliseconds} ms without a '
    'heartbeat of the main thread (window timer every ${MainThreadWatchdog.beatEvery.inMilliseconds} ms), checked '
    'every ${MainThreadWatchdog.checkEvery.inMilliseconds} ms by a background isolate; the place is the window '
    'message being handled, no stack (default)';

/// Слежение в отдельном изоляте: пульс и место — функции раннера (`TayraUiHeartbeat`, `TayraUiPlace` из Tayra.exe,
/// dart:ffi). Их нет (тесты под flutter_tester, другой раннер) — строка `error`, слежение не идёт; остальное
/// приложение работает.
class WindowsMainThreadWatch {
  WindowsMainThreadWatch(this.log, this.jank);

  final AppLog log;

  /// Экран и последнее действие для строки зависания.
  final JankWatch jank;

  Isolate? _isolate;
  RawReceivePort? _port;

  Future<void> start() async {
    final port = RawReceivePort(_onMessage, 'windows main thread watch');
    _port = port;
    try {
      _isolate = await Isolate.spawn(
        _watchMain,
        port.sendPort,
        onError: port.sendPort,
        onExit: port.sendPort,
        errorsAreFatal: true,
        debugName: 'windows main thread watch',
      );
    } on Object catch (e, st) {
      port.close();
      _port = null;
      log.error('windows main thread watch is not started', e, st);
      return;
    }
    log.info(mainThreadWatchLine());
  }

  void _onMessage(Object? m) {
    switch (m) {
      case ['started', final String place, final int ms]:
        log.warn(
          'windows main thread stall: no heartbeat for $ms ms while handling $place; ${jank.context()}',
          fold: false,
        );
      case ['ended', final String place, final int ms]:
        log.warn(
          'windows main thread stall over: the main thread stood $ms ms while handling $place; ${jank.context()}',
          fold: false,
        );
      case ['unavailable', final String why]:
        log.error('windows main thread watch is not running: $why');
      // Необработанная ошибка изолята: [текст, стек] (Isolate.spawn onError).
      case [final String error, final String stack]:
        log.error('windows main thread watch failed: $error\n$stack');
      // onExit: изолят завершился (после ошибки или закрытия).
      case null:
        log.warn('windows main thread watch stopped');
        _port?.close();
        _port = null;
      default:
        log.warn('windows main thread watch: unknown message ${m.runtimeType}');
    }
  }

  void stop() {
    _isolate?.kill(priority: Isolate.immediate);
    _isolate = null;
  }
}

typedef _BeatNative = Uint64 Function();
typedef _Beat = int Function();
typedef _PlaceNative = Int32 Function(Pointer<Utf16>, Int32);
typedef _Place = int Function(Pointer<Utf16>, int);

/// Точка входа изолята слежения.
void _watchMain(SendPort out) {
  final _Beat beat;
  final _Place placeOf;
  try {
    final exe = DynamicLibrary.executable();
    beat = exe.lookupFunction<_BeatNative, _Beat>(
      'TayraUiHeartbeat',
      isLeaf: true,
    );
    placeOf = exe.lookupFunction<_PlaceNative, _Place>(
      'TayraUiPlace',
      isLeaf: true,
    );
  } on ArgumentError catch (e) {
    out.send([
      'unavailable',
      'the runner has no heartbeat functions (${e.message})',
    ]);
    return;
  }
  const cap = 160;
  final buf = calloc<Uint16>(cap).cast<Utf16>();
  String place() {
    final n = placeOf(buf, cap);
    return n > 0 ? buf.toDartString(length: n) : 'an unknown place';
  }

  final sw = Stopwatch()..start();
  final dog = MainThreadWatchdog(
    clock: () => sw.elapsed,
    beat: beat,
    place: place,
    onEvent: (e) => out.send(switch (e) {
      MainThreadStallStarted(:final stalledFor) => [
        'started',
        e.place,
        stalledFor.inMilliseconds,
      ],
      MainThreadStallEnded(:final took) => [
        'ended',
        e.place,
        took.inMilliseconds,
      ],
    }),
  );
  Timer.periodic(MainThreadWatchdog.checkEvery, (_) => dog.check());
}
