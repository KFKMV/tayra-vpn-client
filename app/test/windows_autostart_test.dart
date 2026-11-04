// Запуск Tayra при входе в Windows (platform/windows/autostart.dart, W3): значение записи HKCU\…\Run и сверка с
// настройкой. Настоящий реестр — машина владельца (docs/08, «Проверка W3 на машине»).
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/windows/autostart.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';

import 'windows_shell_fakes.dart';

Future<(WindowsAutostart, FakeShellHost, LocalSettingsStore, AppLog)> _rig({
  Map<String, String> settings = const {},
}) async {
  final log = AppLog();
  final store = await LocalSettingsStore.open(
    MemorySettingsBackend(settings),
    localSettingSpecsFor(windows: true),
    log,
  );
  final host = FakeShellHost();
  return (
    WindowsAutostart(
      host: host,
      settings: store,
      log: log,
      executable: host.executable,
    ),
    host,
    store,
    log,
  );
}

String _text(AppLog log) => [for (final e in log.entries) e.message].join('\n');

void main() {
  test('the run entry: the quoted path and --tray', () {
    expect(
      autostartCommand(r'C:\Program Files\Tayra\Tayra.exe'),
      r'"C:\Program Files\Tayra\Tayra.exe" --tray',
    );
    expect(
      autostartCommand(r'\\server\share\Tayra.exe'),
      r'"\\server\share\Tayra.exe" --tray',
    );
    for (final bad in [
      'Tayra.exe',
      r'Program Files\Tayra.exe',
      r'C:\Tayra\Tayra"x.exe',
      'C:\\Tayra\\Tayra.exe\n--other',
      r'C:\Tayra\Tayra.dll',
    ]) {
      expect(
        () => autostartCommand(bad),
        throwsA(
          isA<AutostartError>().having(
            (e) => e.code,
            'code',
            'autostart_path_invalid',
          ),
        ),
        reason: bad,
      );
    }
  });

  test('turning it on writes the entry, off removes it; the setting follows the registry', () async {
    final (a, host, store, log) = await _rig();
    await a.reconcile();
    expect(host.run, isEmpty);
    await a.setEnabled(true);
    expect(
      host.run[autostartEntryName],
      r'"C:\Program Files\Tayra\Tayra.exe" --tray',
    );
    expect(store.toggle(windowsAutostartKey), isTrue);
    await a.setEnabled(false);
    expect(host.run, isEmpty);
    expect(store.toggle(windowsAutostartKey), isFalse);
    expect(
      _text(log),
      allOf(contains('run entry written'), contains('run entry removed')),
    );
  });

  test(
    'the registry refuses: the setting does not change, the error has a code',
    () async {
      final (a, host, store, _) = await _rig();
      host.writeFails = 'autostart_unavailable';
      await expectLater(
        a.setEnabled(true),
        throwsA(
          isA<AutostartError>().having(
            (e) => e.code,
            'code',
            'autostart_unavailable',
          ),
        ),
      );
      expect(store.toggle(windowsAutostartKey), isFalse);
    },
  );

  test('at start: a moved app rewrites the entry, a stale entry with the setting off is removed', () async {
    final (a, host, _, log) = await _rig(
      settings: {windowsAutostartKey: 'true'},
    );
    host.run[autostartEntryName] = r'"D:\Old\Tayra.exe" --tray';
    await a.reconcile();
    expect(
      host.run[autostartEntryName],
      r'"C:\Program Files\Tayra\Tayra.exe" --tray',
    );
    expect(_text(log), contains('run entry rewritten'));

    final (b, host2, _, _) = await _rig();
    host2.run[autostartEntryName] =
        r'"C:\Program Files\Tayra\Tayra.exe" --tray';
    await b.reconcile();
    expect(host2.run, isEmpty);
  });

  test(
    'turned off by the user in task manager: visible, the entry stays',
    () async {
      final (a, host, _, log) = await _rig(
        settings: {windowsAutostartKey: 'true'},
      );
      host.run[autostartEntryName] =
          r'"C:\Program Files\Tayra\Tayra.exe" --tray';
      host.disabledByUser = true;
      await a.reconcile();
      expect(a.entry.value?.disabledByUser, isTrue);
      expect(host.run, isNotEmpty);
      expect(_text(log), contains('turned off by the user in task manager'));
    },
  );

  test('signing out turns autostart off and removes the entry; connect at windows start is not touched', () async {
    final (a, host, store, log) = await _rig(
      settings: {windowsAutostartKey: 'true', connectOnBootKey: 'true'},
    );
    await a.reconcile();
    expect(host.run, isNotEmpty);
    await a.signedOut();
    expect(host.run, isEmpty);
    expect(store.toggle(windowsAutostartKey), isFalse);
    expect(store.toggle(connectOnBootKey), isTrue);
    expect(_text(log), contains('off because the user signed out'));
  });
}
