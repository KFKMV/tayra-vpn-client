// Диагностика зависаний интерфейса (diag/jank_watch.dart; docs/07, «Зависания интерфейса»).
import 'dart:ui' show FrameTiming;

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/diag/jank_watch.dart';
import 'package:tayra_vpn/src/log.dart';

/// Кадр: [wait] от сигнала до сборки, [build], [raster] (мкс от нуля).
FrameTiming frame({int wait = 0, int build = 10000, int raster = 5000}) {
  final b = wait;
  final bf = b + build;
  return FrameTiming(
    vsyncStart: 0,
    buildStart: b,
    buildFinish: bf,
    rasterStart: bf,
    rasterFinish: bf + raster,
    rasterFinishWallTime: bf + raster,
  );
}

class _HomeScreen extends StatelessWidget {
  const _HomeScreen();

  @override
  Widget build(BuildContext context) => Scaffold(
    body: TextButton(
      key: const Key('open'),
      onPressed: () => Navigator.of(
        context,
      ).push(MaterialPageRoute<void>(builder: (_) => const _DevicesScreen())),
      child: const Text('open'),
    ),
  );
}

class _DevicesScreen extends StatelessWidget {
  const _DevicesScreen();

  @override
  Widget build(BuildContext context) => Scaffold(
    body: TextButton(
      key: const Key('dialog'),
      onPressed: () => showDialog<void>(
        context: context,
        builder: (_) => const AlertDialog(content: Text('?')),
      ),
      child: const Text('dialog'),
    ),
    floatingActionButton: FloatingActionButton(
      key: const Key('sheet'),
      onPressed: () => showModalBottomSheet<void>(
        context: context,
        builder: (_) => const _PickSheet(),
      ),
    ),
  );
}

class _PickSheet extends StatelessWidget {
  const _PickSheet();

  @override
  Widget build(BuildContext context) => const Text('pick');
}

void main() {
  late AppLog log;
  late DateTime now;
  late JankWatch jank;

  List<String> stalls() => [
    for (final e in log.entries)
      if (e.message.startsWith('ui stall:')) e.message,
  ];

  setUp(() {
    log = AppLog();
    now = DateTime.utc(2026, 10, 29, 12);
    jank = JankWatch(log: log, screens: ScreenTracker(), now: () => now);
  });

  test('short frames and short lags are not stalls', () {
    jank.onFrames([frame(build: 200000), frame(build: 5000, raster: 240000)]);
    jank.onEventLoopLag(const Duration(milliseconds: 249));
    expect(stalls(), isEmpty);
    expect(jank.totals.values.every((v) => v == 0), isTrue);
  });

  test('a slow frame: duration, its parts, screen and totals', () {
    jank.onFrames([frame(wait: 300000, build: 90000, raster: 22000)]);
    final line = stalls().single;
    expect(line, startsWith('ui stall: frame 412 ms'));
    expect(line, contains('wait 300 ms, build 90 ms, raster 22 ms'));
    expect(line, contains('on no screen'));
    expect(line, contains('last action: none, last event: none'));
    expect(
      line,
      contains('total 1 (frame 1, dart event loop 0, android main thread 0)'),
    );
    expect(log.entries.last.level, LogLevel.warn);
  });

  testWidgets(
    'at most one line per 10 s: the rest as one summary with the longest',
    (tester) async {
      jank.onEventLoopLag(const Duration(milliseconds: 300));
      now = now.add(const Duration(seconds: 2));
      jank.onMainThreadStall(const Duration(milliseconds: 900));
      now = now.add(const Duration(seconds: 1));
      jank.onFrames([frame(build: 400000)]);
      expect(stalls(), hasLength(1));
      // Конец окна: сводка — одной строкой.
      now = now.add(const Duration(seconds: 7));
      // Таймер сводки поставлен вторым зависанием (через 2 с после строки): до конца окна — 8 с.
      await tester.pump(const Duration(seconds: 8));
      final lines = stalls();
      expect(lines, hasLength(2));
      expect(
        lines[1],
        'ui stall: 2 more in the last 10 s, the longest android main thread 900 ms on no screen; '
        'total 3 (frame 1, dart event loop 1, android main thread 1)',
      );
      // После окна — снова полная строка; одинаковые по шаблону строки не сворачиваются.
      now = now.add(const Duration(seconds: 1));
      jank.onEventLoopLag(const Duration(milliseconds: 500));
      now = now.add(const Duration(seconds: 11));
      jank.onEventLoopLag(const Duration(milliseconds: 700));
      expect(stalls(), hasLength(4));
      expect(stalls()[2], startsWith('ui stall: dart event loop 500 ms'));
      expect(stalls()[3], startsWith('ui stall: dart event loop 700 ms'));
    },
  );

  test('last action and last event: names and how long ago', () {
    jank.noteAction('tap');
    now = now.add(const Duration(milliseconds: 400));
    jank.noteEvent('vpn status connected');
    now = now.add(const Duration(milliseconds: 100));
    jank.onEventLoopLag(const Duration(milliseconds: 600));
    expect(
      stalls().single,
      contains(
        'last action: tap 0.5 s earlier, last event: vpn status connected 0.1 s earlier',
      ),
    );
  });

  testWidgets('the screen on top: route content type, dialogs, back', (
    tester,
  ) async {
    final screens = ScreenTracker();
    final actions = <String>[];
    screens.onAction = actions.add;
    await tester.pumpWidget(
      MaterialApp(navigatorObservers: [screens], home: const _HomeScreen()),
    );
    expect(screens.current(), '_HomeScreen');
    expect(screens.depth, 1);
    await tester.tap(find.byKey(const Key('open')));
    await tester.pumpAndSettle();
    expect(screens.current(), '_DevicesScreen');
    await tester.tap(find.byKey(const Key('dialog')));
    await tester.pumpAndSettle();
    expect(screens.current(), 'AlertDialog');
    expect(screens.depth, 3);
    Navigator.of(tester.element(find.text('?'))).pop();
    await tester.pumpAndSettle();
    expect(screens.current(), '_DevicesScreen');
    // Нижняя панель: её содержимое, а не обёртка BottomSheet Flutter.
    await tester.tap(find.byKey(const Key('sheet')));
    await tester.pumpAndSettle();
    expect(screens.current(), '_PickSheet');
    Navigator.of(tester.element(find.text('pick'))).pop();
    await tester.pumpAndSettle();
    expect(actions, [
      'open a screen',
      'open a dialog or sheet',
      'close a dialog or sheet',
      'open a dialog or sheet',
      'close a dialog or sheet',
    ]);
  });

  testWidgets(
    'started: a tap is the last action, the start line has the values',
    (tester) async {
      final screens = ScreenTracker();
      final w = JankWatch(log: log, screens: screens, now: () => now);
      await tester.pumpWidget(
        MaterialApp(navigatorObservers: [screens], home: const _HomeScreen()),
      );
      w.start();
      expect(
        log.entries.any(
          (e) => e.message.startsWith(
            'ui stall watch: a stall is from 250 ms (frames, the dart event loop and the android main thread, '
            'both checked every 100 ms',
          ),
        ),
        isTrue,
      );
      await tester.tap(find.byKey(const Key('open')));
      await tester.pumpAndSettle();
      w.onMainThreadStall(const Duration(milliseconds: 1200));
      final line = stalls().single;
      expect(
        line,
        startsWith(
          'ui stall: android main thread 1200 ms on _DevicesScreen (2 route(s))',
        ),
      );
      // Касание отмечается после открытия экрана: экран открыло оно.
      expect(line, contains('last action: tap'));
      w.stop();
    },
  );
}
