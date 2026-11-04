// Слежение за главным потоком Windows (platform/windows/main_thread_watch.dart, W3): логика — с поддельными часами и
// пульсом. Настоящий пульс раннера (WM_TIMER, TayraUiHeartbeat) и изолят с FFI — машина владельца (docs/08).
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/platform/windows/main_thread_watch.dart';

void main() {
  late Duration now;
  late int beat;
  late List<MainThreadEvent> events;
  late MainThreadWatchdog dog;

  setUp(() {
    now = Duration.zero;
    beat = 0;
    events = [];
    dog = MainThreadWatchdog(
      clock: () => now,
      beat: () => beat,
      place: () => 'window message WM_TIMER (0x0113) to FLUTTERVIEW',
      onEvent: events.add,
    );
  });

  // Шаг проверки; пульс главного потока растёт, если [alive].
  void step({bool alive = true}) {
    now += MainThreadWatchdog.checkEvery;
    if (alive) beat++;
    dog.check();
  }

  test('a steady heartbeat is no stall', () {
    for (var i = 0; i < 100; i++) {
      step();
    }
    expect(events, isEmpty);
  });

  test('no heartbeat for the threshold: one start with the place, one end with the duration', () {
    step();
    // 1,75 с без пульса — ещё не зависание.
    for (var i = 0; i < 7; i++) {
      step(alive: false);
    }
    expect(events, isEmpty);
    step(alive: false);
    expect(events, hasLength(1));
    final started = events.single as MainThreadStallStarted;
    expect(started.stalledFor, MainThreadWatchdog.defaultThreshold);
    expect(started.place, contains('FLUTTERVIEW'));
    // Стоит дальше — новых строк нет.
    for (var i = 0; i < 12; i++) {
      step(alive: false);
    }
    expect(events, hasLength(1));
    step();
    expect(events, hasLength(2));
    final ended = events.last as MainThreadStallEnded;
    expect(ended.took, const Duration(milliseconds: 5250));
    expect(ended.place, started.place);
    // Снова идёт — ничего.
    step();
    step();
    expect(events, hasLength(2));
  });

  test('the watchdog itself did not run (sleep, debugger): no stall, the count starts again', () {
    step();
    now += const Duration(minutes: 30);
    dog.check();
    step(alive: false);
    step(alive: false);
    expect(events, isEmpty);
  });

  test('the start line names the threshold and the steps', () {
    expect(
      mainThreadWatchLine(),
      allOf(
        contains('2000 ms without a heartbeat'),
        contains('every 250 ms'),
        contains('no stack'),
      ),
    );
  });
}
