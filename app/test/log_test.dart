import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';

void main() {
  group('folding', () {
    test('equal lines up to numbers and time fold into one with ×N', () {
      var now = DateTime.utc(2026, 10, 26, 10);
      final log = AppLog(now: () => now);
      log.info('xray: core: Xray 26.3.27 started');
      now = now.add(const Duration(seconds: 5));
      log.info('xray: core: Xray 26.3.27 started');
      now = now.add(const Duration(seconds: 5));
      log.info('probe took 120 ms at 10:00:10');
      now = now.add(const Duration(seconds: 1));
      log.info('probe took 95 ms at 10:00:11');
      log.warn('probe took 95 ms at 10:00:11');
      expect(log.entries, hasLength(3));
      expect(
        '${log.entries[0]}',
        '2026-10-26T10:00:00.000Z INFO xray: core: Xray 26.3.27 started ×2 '
            '(first 2026-10-26T10:00:00.000Z, last 2026-10-26T10:00:05.000Z)',
      );
      // Текст — первой записи; число повторов и время последней видны.
      expect(log.entries[1].count, 2);
      expect('${log.entries[1]}', contains('probe took 120 ms at 10:00:10 ×2'));
      // Другой уровень — другая запись.
      expect(
        '${log.entries[2]}',
        '2026-10-26T10:00:11.000Z WARN probe took 95 ms at 10:00:11',
      );
    });

    test('lines that differ only in endpoint keys fold and list the keys', () {
      final log = AppLog(now: () => DateTime.utc(2026, 10, 26));
      for (final n in ['de-1', 'fi-2', 'nl-3']) {
        log.info('tunnel endpoint $n/trojan-ws runs on the sing-box adapter');
      }
      expect(log.entries, hasLength(1));
      expect(
        '${log.entries.single}',
        endsWith(
          '×3 (first 2026-10-26T00:00:00.000Z, last 2026-10-26T00:00:00.000Z) '
          'keys: de-1/trojan-ws, fi-2/trojan-ws, nl-3/trojan-ws',
        ),
      );
    });

    test('folded entries count once towards the capacity', () {
      final log = AppLog(capacity: 2, now: () => DateTime.utc(2026));
      for (var i = 0; i < 50; i++) {
        log.info('same $i');
      }
      log.info('other');
      expect(log.entries.map((e) => e.message), ['same 0', 'other']);
      expect(log.entries.first.count, 50);
    });
  });

  group('retention', () {
    test('entries older than the retention go even below the capacity', () {
      var now = DateTime.utc(2026, 10, 1);
      final log = AppLog(now: () => now);
      log.info('old entry');
      now = now.add(const Duration(days: 2));
      log.info('recent entry');
      // Срок не задан — только предел по числу записей.
      expect(log.entries, hasLength(2));
      now = now.add(const Duration(days: 6));
      log.setRetention(const Duration(days: 7));
      expect(log.entries.map((e) => e.message), [
        'recent entry',
        'app log: 1 entry older than 7 day(s) removed (log_retention_days)',
      ]);
    });

    test('a folded entry lives as long as its last repeat', () {
      var now = DateTime.utc(2026, 10, 1);
      final log = AppLog(now: () => now)..setRetention(const Duration(days: 1));
      log.info('tick 1');
      now = now.add(const Duration(hours: 20));
      log.info('tick 2');
      now = now.add(const Duration(hours: 20));
      log.info('tick 3');
      expect(log.entries.single.count, 3);
    });

    test('the setting is applied at once and on change', () async {
      var now = DateTime.utc(2026, 10, 1);
      final log = AppLog(now: () => now);
      final settings = await LocalSettingsStore.open(
        MemorySettingsBackend(),
        localSettingSpecs,
        log,
      );
      final sub = syncLogRetention(log, settings);
      // По умолчанию — «Только в памяти»: срока нет, в памяти — текущий запуск.
      expect(log.retention, isNull);
      expect(
        log.entries.last.message,
        'app log keeps only this run in memory, nothing on disk (log_retention_days=0)',
      );
      await settings.set(logRetentionDaysKey, '7');
      await Future<void>.delayed(Duration.zero);
      expect(log.retention, const Duration(days: 7));
      expect(
        log.entries.last.message,
        'app log keeps entries for 7 day(s) (log_retention_days)',
      );
      await settings.set(logRetentionDaysKey, '1');
      await Future<void>.delayed(Duration.zero);
      expect(log.retention, const Duration(days: 1));
      now = now.add(const Duration(days: 2));
      log.info('later');
      expect(log.entries.first.message, startsWith('app log: '));
      expect(log.entries.last.message, 'later');
      await sub.cancel();
      await settings.close();
    });
  });

  test('warn without folding: lines of one template stay separate', () {
    final log = AppLog();
    log.warn('ui stall: frame 300 ms', fold: false);
    log.warn('ui stall: frame 900 ms', fold: false);
    log.warn('ui stall: frame 400 ms');
    expect(log.entries.map((e) => e.message), [
      'ui stall: frame 300 ms',
      'ui stall: frame 900 ms',
      // Обычная запись того же шаблона сворачивается с предыдущей, как раньше.
    ]);
    expect(log.entries.last.count, 2);
  });
}
