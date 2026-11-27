// Оболочка Windows (platform/windows/windows_shell.dart, W3): закрытие окна в трей по настройке, пояснение о трее один
// раз, команды трея, раздел «Windows» настроек (запуск при входе в Windows, трей, уведомления) и «Подключать VPN при
// включении компьютера» службе. Раннер — заглушка (windows_shell_fakes.dart); настоящие окно, трей, уведомления и
// реестр — CI на Windows (сборка) и машина владельца (docs/08, «Проверка W3 на машине»).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/platform/windows/autostart.dart';
import 'package:tayra_vpn/src/platform/windows/windows_shell.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';
import 'windows_fake_service.dart';
import 'windows_shell_fakes.dart';

Future<(WindowsHarness, FakeShellHost, WindowsShell)> _rig({
  Map<String, String> settings = const {'language': 'en'},
  FakeWindowsService Function(FakePanel p)? service,
  bool hidden = false,
  List<String>? messages,
}) async {
  final p = FakePanel();
  final svc = service?.call(p) ?? FakeWindowsService(p.client());
  final h = await windowsHarness(
    panel: p,
    service: svc,
    token: 't',
    device: deviceRecord(),
    settings: settings,
  );
  final host = FakeShellHost(hidden: hidden);
  final l = await AppLocalizations.delegate.load(const Locale('en'));
  final shell = WindowsShell(
    host: host,
    vpn: h.services.vpn,
    account: h.services.account,
    settings: h.services.settings,
    log: h.services.log,
    showMessage: (t) => messages?.add(t),
    strings: () => l,
  );
  h.services.desktop = shell;
  return (h, host, shell);
}

/// Переключатель настроек [key]: прокрутить к нему целиком и нажать.
Future<void> _flip(WidgetTester tester, String key) async {
  // Список ленивый: строки за краем экрана нет в дереве — сначала прокрутка вверх до неё (она выше), иначе вниз.
  final f = find.byKey(Key(key));
  for (var i = 0; i < 20 && f.evaluate().isEmpty; i++) {
    await tester.drag(find.byType(Scrollable).first, const Offset(0, 300));
    await tester.pumpAndSettle();
  }
  if (f.evaluate().isEmpty) await tester.scrollUntilVisible(f, 200);
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(Key(key)));
  await tester.pumpAndSettle();
}

String _log(AppServices s) =>
    [for (final e in s.log.entries) e.message].join('\n');

void main() {
  testWidgets(
    'windows: the service found a new version — the «new version» notification once per build (W4)',
    (tester) async {
      final (h, host, shell) = await _rig(
        service: (p) => FakeWindowsService(p.client())
          ..updateRelease = {
            'version': '0.9.3',
            'version_code': 34,
            'published': '2026-11-03',
            'size_bytes': 1000,
            'sha256': 'ab' * 32,
            'authenticode': 'unsigned',
          },
      );
      await tester.runAsync(shell.start);
      shell.watchUpdates(h.services.updates);
      await tester.runAsync(h.services.updates.check);
      await tester.runAsync(h.services.updates.check);
      final updates = host.notices
          .where((n) => n.$2.contains('0.9.3'))
          .toList();
      expect(updates, hasLength(1), reason: '${host.notices}');
    },
  );

  testWidgets(
    'closing the window: hidden to the tray by the setting (on by default), the notice only once',
    (tester) async {
      final (h, host, shell) = await _rig();
      await shell.start();
      expect(closeHidesToTray(h.services.settings), isTrue);
      expect(host.closeToTray, [true]);
      expect(host.trays, isNotEmpty);
      // Первое закрытие в трей — пояснение и отметка; второе — без пояснения.
      shell.onHiddenToTray();
      await tester.pumpAndSettle();
      expect(host.notices.single.$1, 'Tayra is in the tray');
      expect(h.services.settings.toggle(windowsTrayNoticeShownKey), isTrue);
      shell.onHiddenToTray();
      await tester.pumpAndSettle();
      expect(host.notices, hasLength(1));
      // Выключено — закрытие окна закрывает приложение и отключает VPN этого пользователя.
      await h.services.settings.set(windowsCloseToTrayKey, 'false');
      await tester.pumpAndSettle();
      expect(host.closeToTray, [true, false]);
      expect(closeHidesToTray(h.services.settings), isFalse);
      expect(
        _log(h.services),
        contains(
          'closing the window quits the app and disconnects the vpn of this user (windows_close_to_tray=false, the setting)',
        ),
      );
      shell.stop();
    },
  );

  testWidgets(
    'started with --tray: logged; tray commands and runner errors are logged with the place',
    (tester) async {
      final (h, host, shell) = await _rig(hidden: true);
      await shell.start();
      expect(shell.startedHidden, isTrue);
      shell
        ..onTrayCommand('open')
        ..onTrayCommand('bogus')
        ..onShellError('taskbar created: NIM_ADD', 'error 1460: timeout');
      await tester.pumpAndSettle();
      final text = _log(h.services);
      expect(
        text,
        contains(
          'started in the tray without a window (--tray, autostart at sign-in)',
        ),
      );
      expect(host.quits, 0);
      expect(text, contains('unknown tray command "bogus"'));
      expect(
        text,
        contains(
          'windows shell: taskbar created: NIM_ADD: error 1460: timeout',
        ),
      );
      shell.stop();
    },
  );

  testWidgets(
    'settings: the windows section — autostart, tray, notifications, connect when the computer starts',
    (tester) async {
      final (h, host, shell) = await _rig();
      final svc = h.service;
      svc
        ..owner = windowsUserA
        ..feedUrl = deviceRecord().configUrl.toString()
        ..publish();
      h.services.vpn.syncServiceSettings(h.services.settings);
      await shell.start();
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      // «Подключать VPN при включении компьютера» — службе (boot.connect), без автозапуска интерфейса.
      await _flip(tester, connectOnBootKey);
      expect(svc.connectOnBoot, isTrue);
      expect(host.run, isEmpty);
      // «Запускать Tayra при входе в Windows» — запись Run, «Подключать VPN…» не меняется.
      await _flip(tester, windowsAutostartKey);
      expect(
        host.run[autostartEntryName],
        r'"C:\Program Files\Tayra\Tayra.exe" --tray',
      );
      expect(h.services.settings.toggle(windowsAutostartKey), isTrue);
      expect(svc.connectOnBoot, isTrue);
      await _flip(tester, connectOnBootKey);
      expect(svc.connectOnBoot, isFalse);
      expect(host.run, isNotEmpty);
      // Реестр отказал — текст с кодом, настройка прежняя.
      host.writeFails = 'autostart_unavailable';
      await _flip(tester, windowsAutostartKey);
      expect(
        find.textContaining('Could not change starting Tayra'),
        findsOneWidget,
      );
      expect(h.services.settings.toggle(windowsAutostartKey), isTrue);
      host.writeFails = null;
      // Выключено в «Диспетчере задач» — видно в описании.
      host.disabledByUser = true;
      await shell.autostart!.reconcile();
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Windows has disabled Tayra at startup'),
        findsOneWidget,
      );
      // Трей и уведомления — переключатели с описанием.
      for (final key in [
        windowsCloseToTrayKey,
        notifyConnectedKey,
        notifyLostKey,
        notifyKillSwitchKey,
        notifyReconnectedKey,
      ]) {
        await tester.scrollUntilVisible(find.byKey(Key(key)), 100);
        expect(find.byKey(Key(key)), findsOneWidget, reason: key);
      }
      await _flip(tester, notifyReconnectedKey);
      expect(h.services.settings.toggle(notifyReconnectedKey), isFalse);
      // «Выйти» — автозапуск выключен и запись удалена.
      await _flip(tester, 'sign-out');
      expect(host.run, isEmpty);
      expect(h.services.settings.toggle(windowsAutostartKey), isFalse);
      shell.stop();
    },
  );

  testWidgets(
    'connect when the computer starts: the other windows user cannot change it',
    (tester) async {
      final (h, _, shell) = await _rig();
      final svc = h.service;
      svc
        ..owner = windowsUserB
        ..feedUrl = 'https://sub.example.net/sub/x?format=native-v1'
        ..publish();
      h.services.vpn.syncServiceSettings(h.services.settings);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      final tile = tester.widget<SwitchListTile>(
        find.byKey(const Key(connectOnBootKey)),
      );
      expect(tile.onChanged, isNull);
      expect(
        find.textContaining('changed by the Windows user who set up the VPN'),
        findsOneWidget,
      );
      expect(svc.callsOf(windowsUserA), isNot(contains('boot.connect')));
      expect(svc.connectOnBoot, isNull);
      shell.stop();
    },
  );

  test(
    'quitting the app and the vpn: by the state of the service and the owner',
    () {
      QuitVpn of(VpnStatus s, [VpnOwner owner = VpnOwner.self]) =>
          quitVpnAction(s, owner);
      final holding = VpnHold(reason: killSwitchHoldReason, mode: 'blocked');
      final boot = VpnHold(reason: killSwitchBootHoldReason, mode: 'blocked');
      final cases = <(String, QuitVpn, QuitVpn)>[
        (
          'disconnected',
          of(vpnStatus(VpnStateKind.disconnected)),
          QuitVpn.nothing,
        ),
        (
          'failed without the kill switch',
          of(vpnStatus(VpnStateKind.failed, errorCode: 'probe_failed')),
          QuitVpn.nothing,
        ),
        (
          'connected',
          of(vpnStatus(VpnStateKind.connected)),
          QuitVpn.disconnect,
        ),
        (
          'connecting',
          of(vpnStatus(VpnStateKind.connecting)),
          QuitVpn.disconnect,
        ),
        ('probing', of(vpnStatus(VpnStateKind.probing)), QuitVpn.disconnect),
        (
          'reconnecting',
          of(vpnStatus(VpnStateKind.reconnecting)),
          QuitVpn.disconnect,
        ),
        (
          'failed, the kill switch holds',
          of(vpnStatus(VpnStateKind.failed, hold: holding)),
          QuitVpn.disconnect,
        ),
        (
          'holding since the computer started',
          of(vpnStatus(VpnStateKind.connecting, hold: boot)),
          QuitVpn.disconnect,
        ),
        (
          'disconnecting',
          of(vpnStatus(VpnStateKind.disconnecting)),
          QuitVpn.wait,
        ),
        (
          'another windows user',
          of(vpnStatus(VpnStateKind.connected), VpnOwner.other),
          QuitVpn.otherOwner,
        ),
        (
          'service unavailable',
          of(vpnStatus(VpnStateKind.connected)..serviceBound = false),
          QuitVpn.serviceUnavailable,
        ),
      ];
      for (final (name, got, want) in cases) {
        expect(got, want, reason: name);
      }
    },
  );

  /// Служба: VPN пользователя A подключён.
  FakeWindowsService connectedService(FakePanel p) =>
      FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = deviceRecord().configUrl.toString()
        ..state = 'connected'
        ..killSwitch = 'on'
        ..since = 1;

  testWidgets(
    '«Quit» in the tray: the vpn of this user is disconnected through the service, then the app quits',
    (tester) async {
      final (h, host, shell) = await _rig(service: connectedService);
      await shell.start();
      await tester.pumpAndSettle();
      expect(h.services.vpn.value.state, VpnStateKind.connected);
      shell.onTrayCommand('quit');
      await tester.pumpAndSettle();
      expect(h.service.callsOf(windowsUserA), contains('disconnect'));
      expect(h.services.vpn.value.state, VpnStateKind.disconnected);
      expect(host.quits, 1);
      final text = _log(h.services);
      expect(
        text,
        contains('vpn disconnect: quitting the app (the tray menu «Quit»)'),
      );
      expect(
        text,
        contains('quit (the tray menu «Quit»): the vpn is disconnected in'),
      );
      shell.stop();
    },
  );

  testWidgets(
    'closing the window with «minimize to the tray» off: the vpn is disconnected, then the app quits',
    (tester) async {
      final (h, host, shell) = await _rig(
        settings: const {'language': 'en', windowsCloseToTrayKey: 'false'},
        service: connectedService,
      );
      await shell.start();
      await tester.pumpAndSettle();
      expect(host.closeToTray, [false]);
      shell.onTrayCommand('close');
      await tester.pumpAndSettle();
      expect(h.service.callsOf(windowsUserA), contains('disconnect'));
      expect(host.quits, 1);
      expect(
        _log(h.services),
        contains(
          'vpn disconnect: quitting the app (the window is closed without the tray)',
        ),
      );
      shell.stop();
    },
  );

  testWidgets(
    'quit: the vpn is not disconnected — the app stays open, the window is shown with the error',
    (tester) async {
      final messages = <String>[];
      final (h, host, shell) = await _rig(
        service: (p) =>
            connectedService(p)..disconnectFails = 'kill_switch_failed',
        messages: messages,
      );
      await shell.start();
      await tester.pumpAndSettle();
      shell.onTrayCommand('quit');
      await tester.pumpAndSettle();
      expect(host.quits, 0);
      expect(host.shown, 1);
      expect(
        messages.single,
        startsWith(
          'Could not disconnect VPN, so the app stays open: '
          'The VPN could not turn its leak protection on or off',
        ),
      );
      expect(
        _log(h.services),
        contains(
          'quit (the tray menu «Quit»): the vpn is not disconnected (kill_switch_failed): the app stays open',
        ),
      );
      shell.stop();
    },
  );

  testWidgets(
    'quit: the service does not disconnect in time — the app stays open with the error',
    (tester) async {
      final messages = <String>[];
      final (h, host, shell) = await _rig(
        service: (p) => connectedService(p)..disconnectHangs = true,
        messages: messages,
      );
      await shell.start();
      await tester.pumpAndSettle();
      shell.onTrayCommand('quit');
      await tester.pump();
      // Второй запрос, пока первый ждёт, ничего не запускает.
      shell.onTrayCommand('close');
      await tester.pump(quitDisconnectWait + const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(host.quits, 0);
      expect(host.shown, 1);
      expect(
        messages.single,
        'Could not disconnect VPN, so the app stays open: '
        'The VPN service is not responding. Restart the app.',
      );
      final text = _log(h.services);
      expect(text, contains('while the app is already quitting'));
      expect(
        text,
        contains(
          'quit (the tray menu «Quit»): the vpn is not disconnected in 10 s (state connected): the app stays open',
        ),
      );
      shell.stop();
    },
  );

  testWidgets(
    'quit: the vpn of another windows user is not disconnected, the app quits',
    (tester) async {
      final (h, host, shell) = await _rig(
        service: (p) => connectedService(p)..owner = windowsUserB,
      );
      await shell.start();
      await tester.pumpAndSettle();
      shell.onTrayCommand('quit');
      await tester.pumpAndSettle();
      expect(h.service.callsOf(windowsUserA), isNot(contains('disconnect')));
      expect(h.service.state, 'connected');
      expect(host.quits, 1);
      expect(
        _log(h.services),
        contains('set up by another windows user, it is not disconnected'),
      );
      shell.stop();
    },
  );

  testWidgets('quit: the vpn is not connected — the app quits at once', (
    tester,
  ) async {
    final (h, host, shell) = await _rig();
    await shell.start();
    shell.onTrayCommand('quit');
    await tester.pumpAndSettle();
    expect(h.service.callsOf(windowsUserA), isNot(contains('disconnect')));
    expect(host.quits, 1);
    expect(
      _log(h.services),
      contains('quit (the tray menu «Quit»): the vpn is not connected'),
    );
    shell.stop();
  });
}
