// Трей Windows (platform/windows/tray.dart, W3): значок и меню по состоянию VPN, подсказка без параметров серверов,
// «Подключить»/«Отключить» из трея через службу с правилами владельца. Настоящий Shell_NotifyIcon, светлая и тёмная
// панель задач — машина владельца (docs/08, «Проверка W3 на машине»).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/platform/windows/tray.dart';
import 'package:tayra_vpn/src/platform/windows/windows_shell_api.g.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';
import 'windows_fake_service.dart';
import 'windows_shell_fakes.dart';

final _holding = VpnHold(reason: killSwitchHoldReason, mode: 'blocked');

VpnVariant _variant() => VpnVariant(
  key: 'de-1/vless-reality',
  node: 'de-1',
  country: 'DE',
  city: 'fra',
  profile: 'vless-reality',
  profileLabel: 'VLESS Reality',
  choicePlace: true,
  choiceProtocol: true,
  status: 'ok',
);

void main() {
  test('tray state from the vpn state, the owner and the device', () {
    TrayState st(
      VpnStatus s, {
      VpnOwner owner = VpnOwner.self,
      bool device = true,
    }) => trayStateFor(status: s, owner: owner, hasDevice: device);

    final cases = <(String, TrayState, TrayIcon, TrayToggle, bool)>[
      (
        'connected',
        st(vpnStatus(VpnStateKind.connected)),
        TrayIcon.connected,
        TrayToggle.disconnect,
        true,
      ),
      (
        'disconnected',
        st(vpnStatus(VpnStateKind.disconnected)),
        TrayIcon.disconnected,
        TrayToggle.connect,
        true,
      ),
      (
        'connecting',
        st(vpnStatus(VpnStateKind.connecting)),
        TrayIcon.connecting,
        TrayToggle.disconnect,
        true,
      ),
      (
        'probing',
        st(vpnStatus(VpnStateKind.probing)),
        TrayIcon.connecting,
        TrayToggle.disconnect,
        true,
      ),
      (
        'reconnecting',
        st(vpnStatus(VpnStateKind.reconnecting)),
        TrayIcon.connecting,
        TrayToggle.disconnect,
        true,
      ),
      (
        'disconnecting',
        st(vpnStatus(VpnStateKind.disconnecting)),
        TrayIcon.connecting,
        TrayToggle.disconnect,
        false,
      ),
      (
        'failed',
        st(vpnStatus(VpnStateKind.failed, errorCode: 'probe_failed')),
        TrayIcon.failed,
        TrayToggle.connect,
        true,
      ),
      (
        'kill switch holding',
        st(
          vpnStatus(
            VpnStateKind.failed,
            errorCode: 'network_unavailable',
            hold: _holding,
          ),
        ),
        TrayIcon.holding,
        TrayToggle.disconnect,
        true,
      ),
      (
        // Интернет закрыт с включения компьютера (решение 03.11.2026): тот же знак «интернет закрыт» и «Отключить» —
        // и пока служба подключается снова.
        'kill switch holding since the computer started, retrying',
        st(
          vpnStatus(
            VpnStateKind.connecting,
            hold: VpnHold(reason: killSwitchBootHoldReason, mode: 'blocked'),
          ),
        ),
        TrayIcon.holding,
        TrayToggle.disconnect,
        true,
      ),
      (
        'holding, another windows user: may unblock',
        st(
          vpnStatus(VpnStateKind.failed, hold: _holding),
          owner: VpnOwner.other,
          device: false,
        ),
        TrayIcon.holding,
        TrayToggle.disconnect,
        true,
      ),
      (
        'another windows user',
        st(vpnStatus(VpnStateKind.connected), owner: VpnOwner.other),
        TrayIcon.connected,
        TrayToggle.disconnect,
        false,
      ),
      (
        'not signed in',
        st(vpnStatus(VpnStateKind.disconnected), device: false),
        TrayIcon.disconnected,
        TrayToggle.none,
        false,
      ),
      (
        'service unavailable',
        st(vpnStatus(VpnStateKind.disconnected)..serviceBound = false),
        TrayIcon.failed,
        TrayToggle.connect,
        false,
      ),
    ];
    for (final (name, got, icon, toggle, enabled) in cases) {
      expect(got.icon, icon, reason: name);
      expect(got.toggle, toggle, reason: name);
      expect(got.toggleEnabled, enabled, reason: name);
    }
  });

  test('tooltip: state and place, no server parameters; menu texts; long tooltips are cut', () async {
    final l = await AppLocalizations.delegate.load(const Locale('ru'));
    final s = vpnStatus(
      VpnStateKind.connected,
      current: 'de-1/vless-reality',
      variants: [_variant()],
    );
    final place = currentPlace(s, (c, city) => '$c, $city');
    final view = trayViewFor(
      l: l,
      status: s,
      state: trayStateFor(status: s, owner: VpnOwner.self, hasDevice: true),
      place: place,
    );
    expect(view.tooltip, 'Tayra VPN: Подключено · DE, fra');
    expect(view.tooltip, isNot(contains('de-1')));
    expect(view.tooltip, isNot(contains('vless')));
    expect(view.openLabel, 'Открыть Tayra');
    expect(view.toggleLabel, 'Отключить');
    // Текст пункта — из словаря (ARB — экспорт VPN-system): «Закрыть приложение» отключает VPN и закрывает приложение.
    expect(view.quitLabel, l.trayQuit);
    final holding = trayViewFor(
      l: l,
      status: vpnStatus(VpnStateKind.failed, hold: _holding),
      state: TrayState(
        icon: TrayIcon.holding,
        toggle: TrayToggle.disconnect,
        toggleEnabled: true,
      ),
      place: null,
    );
    expect(
      holding.tooltip,
      'Tayra VPN: интернет заблокирован до подключения VPN',
    );
    final long = trayViewFor(
      l: l,
      status: s,
      state: trayStateFor(status: s, owner: VpnOwner.self, hasDevice: true),
      place: 'x' * 200,
    );
    expect(long.tooltip.length, trayTooltipMax);
    expect(long.tooltip, endsWith('…'));
  });

  testWidgets(
    'tray: the icon follows the service, connect and disconnect from the tray go through the service',
    (tester) async {
      final p = FakePanel()
        ..on('GET /v1/subscription', 200, fixture('subscription_active'))
        ..on('GET /v1/devices', 200, fixture('devices'));
      final svc = FakeWindowsService(p.client());
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      svc.owner = windowsUserA;
      svc.feedUrl = deviceRecord().configUrl.toString();
      svc.publish();
      await tester.pumpAndSettle();
      final host = FakeShellHost();
      final l = await AppLocalizations.delegate.load(const Locale('en'));
      final errors = <String>[];
      final tray = WindowsTray(
        host: host,
        vpn: h.services.vpn,
        account: h.services.account,
        log: h.services.log,
        strings: () => l,
        lang: () => 'en',
        showError: errors.add,
      );
      await tray.start();
      expect(host.trays.last.icon, TrayIcon.disconnected);
      expect(host.trays.last.toggleLabel, 'Connect');
      await tray.toggle();
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('connect'));
      svc
        ..state = 'connected'
        ..since = 1
        ..publish();
      await tester.pumpAndSettle();
      expect(host.trays.last.icon, TrayIcon.connected);
      expect(host.trays.last.toggleLabel, 'Disconnect');
      await tray.toggle();
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('disconnect'));
      // Подключение не удалось — значок отказа, «Подключить» снова доступен.
      svc
        ..state = 'disconnected'
        ..publish();
      await tester.pumpAndSettle();
      svc.connectFails = 'kill_switch_failed';
      await tray.toggle();
      await tester.pumpAndSettle();
      expect(host.trays.last.icon, TrayIcon.failed);
      expect(host.trays.last.toggleLabel, 'Connect');
      expect(errors, isEmpty);
      // Другой пользователь Windows — пункт недоступен, команда из трея ничего не делает.
      svc
        ..owner = windowsUserB
        ..publish();
      await tester.pumpAndSettle();
      expect(host.trays.last.toggleEnabled, isFalse);
      final before = svc.callsOf(windowsUserA).length;
      await tray.toggle();
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA).length, before);
      tray.stop();
    },
  );
}
