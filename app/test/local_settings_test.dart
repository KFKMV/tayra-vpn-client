import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';

const _specs = [
  LocalSettingSpec(
    key: 'mode',
    kind: SettingKind.choice,
    defaultValue: 'a',
    options: ['a', 'b'],
  ),
  LocalSettingSpec(
    key: 'x',
    kind: SettingKind.toggle,
    defaultValue: 'false',
    excludes: ['y'],
  ),
  LocalSettingSpec(
    key: 'y',
    kind: SettingKind.toggle,
    defaultValue: 'true',
    excludes: ['x'],
  ),
];

void main() {
  test('defaults are written explicitly on first start and logged', () async {
    final backend = MemorySettingsBackend();
    final log = AppLog();
    final s = await LocalSettingsStore.open(
      backend,
      localSettingSpecsFor(windows: false),
      log,
    );
    expect(backend.data, {
      'theme_mode': 'system',
      'language': 'system',
      'vpn_permission_intro_shown': 'false',
      'update_channel': 'stable',
      'update_auto_check': 'true',
      'update_reconnect_vpn': 'true',
      'vpn_block_notice': 'true',
      'vpn_checks_while_asleep': 'false',
      'log_retention_days': '0',
      'vpn_block_checks': 'true',
      'vpn_always_on_pause': 'true',
      'vpn_connect_on_boot': 'false',
    });
    expect(s.value('theme_mode'), 'system');
    expect(s.toggle('vpn_permission_intro_shown'), isFalse);
    expect(
      log.entries.map((e) => e.message),
      containsAll([
        'local setting default written: theme_mode=system',
        'local setting default written: vpn_permission_intro_shown=false',
        'local setting default written: update_channel=stable',
        'local setting default written: log_retention_days=0',
        'local setting default written: vpn_block_notice=true',
        'local setting default written: vpn_block_checks=true',
        'local setting default written: vpn_always_on_pause=true',
        'local setting default written: vpn_connect_on_boot=false',
      ]),
    );
  });

  test(
    'stored values are kept; invalid ones are rewritten with a warning',
    () async {
      final backend = MemorySettingsBackend({
        'theme_mode': 'dark',
        'language': 'klingon',
        'other': 'kept',
      });
      final log = AppLog();
      final s = await LocalSettingsStore.open(backend, localSettingSpecs, log);
      expect(s.value('theme_mode'), 'dark');
      expect(s.value('language'), 'system');
      expect(backend.data['language'], 'system');
      expect(backend.data['other'], 'kept');
      expect(
        log.entries.where((e) => e.level == LogLevel.warn).single.message,
        contains('"klingon"'),
      );
    },
  );

  test(
    'turning a toggle on switches off the excluded one and reports it',
    () async {
      final backend = MemorySettingsBackend();
      final s = await LocalSettingsStore.open(backend, _specs, AppLog());
      expect(s.toggle('y'), isTrue);
      final changes = <SettingsChange>[];
      final sub = s.changes.listen(changes.add);
      final c = await s.set('x', 'true');
      expect(c.switchedOff, ['y']);
      expect(s.toggle('x') && !s.toggle('y'), isTrue);
      expect(backend.data['y'], 'false');
      // Выключение не трогает другие.
      expect((await s.set('x', 'false')).switchedOff, isEmpty);
      await Future<void>.delayed(Duration.zero);
      expect(changes.length, 2);
      await sub.cancel();
    },
  );

  test('unknown key and invalid value are errors with a code', () async {
    final s = await LocalSettingsStore.open(
      MemorySettingsBackend(),
      _specs,
      AppLog(),
    );
    await expectLater(
      s.set('nope', 'a'),
      throwsA(
        isA<SettingsError>().having(
          (e) => e.code,
          'code',
          'local_setting_unknown',
        ),
      ),
    );
    await expectLater(
      s.set('mode', 'c'),
      throwsA(
        isA<SettingsError>().having(
          (e) => e.code,
          'code',
          'local_setting_value_invalid',
        ),
      ),
    );
    expect(() => s.value('nope'), throwsStateError);
  });

  test('spec mistakes are rejected at start', () async {
    for (final specs in [
      [
        const LocalSettingSpec(
          key: 'a',
          kind: SettingKind.choice,
          defaultValue: 'z',
          options: ['a'],
        ),
      ],
      [
        const LocalSettingSpec(
          key: 'a',
          kind: SettingKind.toggle,
          defaultValue: 'false',
          excludes: ['missing'],
        ),
      ],
      [_specs[0], _specs[0]],
    ]) {
      await expectLater(
        LocalSettingsStore.open(MemorySettingsBackend(), specs, AppLog()),
        throwsArgumentError,
      );
    }
  });

  test('windows settings (W3): only on windows, defaults written explicitly at first start, kept after a restart', () async {
    final windowsKeys = {
      'windows_close_to_tray': 'true',
      'windows_tray_notice_shown': 'false',
      'windows_autostart': 'false',
      'notify_vpn_connected': 'true',
      'notify_vpn_lost': 'true',
      'notify_kill_switch': 'true',
      'notify_vpn_reconnected': 'true',
    };
    // Android: настроек Windows нет ни в хранилище, ни в спецификации.
    final android = MemorySettingsBackend();
    await LocalSettingsStore.open(
      android,
      localSettingSpecsFor(windows: false),
      AppLog(),
    );
    expect(
      android.data.keys.toSet().intersection(windowsKeys.keys.toSet()),
      isEmpty,
    );
    // Windows: значения по умолчанию записаны явно и видны в журнале.
    final backend = MemorySettingsBackend();
    final log = AppLog();
    final s = await LocalSettingsStore.open(
      backend,
      localSettingSpecsFor(windows: true),
      log,
    );
    for (final MapEntry(:key, :value) in windowsKeys.entries) {
      expect(backend.data[key], value, reason: key);
      expect(
        log.entries.map((e) => e.message),
        contains('local setting default written: $key=$value'),
      );
    }
    // «Подключать VPN при включении компьютера» — та же настройка, что на Android, и она не зависит от автозапуска.
    expect(backend.data['vpn_connect_on_boot'], 'false');
    final on = await s.set('windows_autostart', 'true');
    expect(on.switchedOff, isEmpty);
    expect(s.toggle('vpn_connect_on_boot'), isFalse);
    await s.set('vpn_connect_on_boot', 'true');
    expect(s.toggle('windows_autostart'), isTrue);
    await s.set('windows_autostart', 'false');
    expect(s.toggle('vpn_connect_on_boot'), isTrue);
    await s.set('notify_vpn_reconnected', 'false');
    await s.set('windows_close_to_tray', 'false');
    // Перезапуск: значения — из хранилища, без подстановок.
    final log2 = AppLog();
    final again = await LocalSettingsStore.open(
      backend,
      localSettingSpecsFor(windows: true),
      log2,
    );
    expect(again.toggle('vpn_connect_on_boot'), isTrue);
    expect(again.toggle('windows_autostart'), isFalse);
    expect(again.toggle('notify_vpn_reconnected'), isFalse);
    expect(again.toggle('windows_close_to_tray'), isFalse);
    expect(
      log2.entries.where(
        (e) => e.message.startsWith('local setting default written'),
      ),
      isEmpty,
    );
  });

  test('settings of older versions (notify_update) are removed at start with a log line', () async {
    final backend = MemorySettingsBackend({'notify_update': 'false'});
    final log = AppLog();
    await LocalSettingsStore.open(
      backend,
      localSettingSpecsFor(windows: true),
      log,
    );
    expect(backend.data.containsKey('notify_update'), isFalse);
    expect(
      log.entries.map((e) => e.message),
      contains(
        'local setting notify_update=false of an older version removed: the setting no longer exists',
      ),
    );
  });
}
