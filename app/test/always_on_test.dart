// Постоянная VPN Android и «Отключить» (docs/07, «Постоянная VPN: пауза и предупреждение Android»): предупреждение при
// выключенной «Пауза вместо отключения», пауза на главном экране, настройка в «Защите от утечек» и передача службе.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

Future<Harness> _connected(
  WidgetTester tester, {
  Map<String, String> settings = const {'language': 'en'},
  LeakProtection? leak,
}) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: settings,
  );
  h.bridge.leak = leak;
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  h.services.vpn.onStatus(vpnStatus(VpnStateKind.connected, since: 1));
  await tester.pumpAndSettle();
  return h;
}

Future<void> _tapToggle(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('vpn-toggle')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'pause off under always-on: the warning first; cancel and settings keep the VPN, "disconnect anyway" disconnects',
    (tester) async {
      final h = await _connected(
        tester,
        settings: {'language': 'en', 'vpn_always_on_pause': 'false'},
        leak: LeakProtection(alwaysOn: true, lockdown: false),
      );
      await _tapToggle(tester);
      expect(find.byKey(const Key('always-on-dialog')), findsOneWidget);
      expect(find.text('Always-on VPN is on'), findsOneWidget);
      expect(
        find.textContaining('Can\'t connect to always-on VPN'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('always-on-cancel')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, isNot(contains('disconnect')));

      await _tapToggle(tester);
      await tester.tap(find.byKey(const Key('always-on-settings')));
      await tester.pumpAndSettle();
      expect(h.platform.systemScreens, ['vpn-settings']);
      expect(h.bridge.calls, isNot(contains('disconnect')));

      await _tapToggle(tester);
      await tester.tap(find.byKey(const Key('always-on-disconnect')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls.where((c) => c == 'disconnect'), hasLength(1));
      expect(
        h.services.log.entries.map((e) => e.message),
        containsAll([
          'always-on warning answered: cancel',
          'always-on warning answered: openSettings',
          'always-on warning answered: disconnect',
        ]),
      );
    },
  );

  testWidgets('pause off, always-on off or unknown: no warning', (
    tester,
  ) async {
    final h = await _connected(
      tester,
      settings: {'language': 'en', 'vpn_always_on_pause': 'false'},
      leak: LeakProtection(alwaysOn: false, lockdown: false),
    );
    await _tapToggle(tester);
    expect(find.byKey(const Key('always-on-dialog')), findsNothing);
    expect(h.bridge.calls, contains('disconnect'));

    // Служба не ответила — отключение без окна, причина в журнале.
    h.bridge.leak = null;
    h.services.vpn.onStatus(vpnStatus(VpnStateKind.connected, since: 1));
    await tester.pumpAndSettle();
    await _tapToggle(tester);
    expect(find.byKey(const Key('always-on-dialog')), findsNothing);
    expect(h.bridge.calls.where((c) => c == 'disconnect'), hasLength(2));
    expect(
      h.services.log.entries.map((e) => e.message),
      contains(contains('the always-on vpn state is unknown')),
    );
  });

  for (final (lang, paused, direct, blocked, settings, hint) in [
    (
      'en',
      'Paused',
      'Traffic goes directly, without the VPN',
      'Connections are blocked',
      'Open VPN settings',
      'Turn it off in Android settings to use another VPN app. Automatic connection after a restart is a separate option: “Connect VPN when the phone starts”.',
    ),
    (
      'ru',
      'На паузе',
      'Трафик идёт напрямую, без VPN',
      'Соединения заблокированы',
      'Открыть настройки VPN',
      'В Android для Tayra включена «Постоянная VPN». Чтобы использовать другое VPN-приложение, отключите её в настройках Android. Автоматическое подключение Tayra после перезагрузки настраивается отдельно: «Подключать VPN после включения телефона».',
    ),
  ]) {
    testWidgets(
      'pause on (default, $lang): no warning, the service pauses, the home screen says so',
      (tester) async {
        final h = await _connected(
          tester,
          settings: {'language': lang},
          leak: LeakProtection(alwaysOn: true, lockdown: false),
        );
        expect(h.services.settings.toggle('vpn_always_on_pause'), isTrue);
        await _tapToggle(tester);
        expect(find.byKey(const Key('always-on-dialog')), findsNothing);
        expect(h.bridge.calls, contains('disconnect'));

        h.services.vpn.onStatus(
          vpnStatus(
            VpnStateKind.disconnected,
            hold: VpnHold(reason: 'pause', mode: 'direct'),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.text(paused), findsOneWidget);
        expect(
          tester.widget<Text>(find.byKey(const Key('vpn-paused'))).data,
          contains(direct),
        );
        // Подсказка: пока постоянная VPN у Tayra, другие VPN не запустятся; чем её заменить.
        expect(
          tester.widget<Text>(find.byKey(const Key('vpn-always-on-hint'))).data,
          contains(hint),
        );
        await tester.scrollUntilVisible(
          find.byKey(const Key('vpn-paused-settings')),
          200,
        );
        expect(find.text(settings), findsOneWidget);
        await tester.tap(find.byKey(const Key('vpn-paused-settings')));
        await tester.pumpAndSettle();
        expect(h.platform.systemScreens, ['vpn-settings']);

        h.services.vpn.onStatus(
          vpnStatus(
            VpnStateKind.disconnected,
            hold: VpnHold(reason: 'pause', mode: 'blocked'),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.textContaining(blocked), findsOneWidget);

        // Подключение держит интерфейс без паузы: строки паузы нет.
        h.services.vpn.onStatus(
          vpnStatus(
            VpnStateKind.connecting,
            hold: VpnHold(reason: 'connecting', mode: 'direct'),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('vpn-paused')), findsNothing);
        expect(find.byKey(const Key('vpn-always-on-hint')), findsNothing);
        expect(find.text(paused), findsNothing);
      },
    );
  }

  testWidgets(
    'pause with "connect when the phone starts" on: the hint says always-on only duplicates it',
    (tester) async {
      final h = await _connected(
        tester,
        settings: {'language': 'en', 'vpn_connect_on_boot': 'true'},
        leak: LeakProtection(alwaysOn: true, lockdown: false),
      );
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.disconnected,
          hold: VpnHold(reason: 'pause', mode: 'direct'),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('vpn-always-on-hint'))).data,
        contains(
          'Tayra’s connect-at-startup option is already enabled separately',
        ),
      );
    },
  );

  testWidgets(
    'pause: the VPN settings do not open — the path is shown, nothing fails silently',
    (tester) async {
      final h = await _connected(
        tester,
        leak: LeakProtection(alwaysOn: true, lockdown: false),
      );
      h.platform.settingsError = 'vpn_settings_unavailable';
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.disconnected,
          hold: VpnHold(reason: 'pause', mode: 'direct'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('vpn-paused-settings')),
        200,
      );
      await tester.tap(find.byKey(const Key('vpn-paused-settings')));
      await tester.pumpAndSettle();
      expect(h.platform.systemScreens, isEmpty);
      expect(find.textContaining('Network & internet → VPN'), findsOneWidget);
    },
  );

  testWidgets(
    'leak protection: the pause setting is on by default, turned off there and sent to the service',
    (tester) async {
      final h = await harness(token: 't', device: deviceRecord());
      h.services.vpn.syncServiceSettings(h.services.settings);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-leak-protection')),
        200,
      );
      await tester.tap(find.byKey(const Key('open-leak-protection')));
      await tester.pumpAndSettle();
      final tile = find.byKey(const Key('vpn_always_on_pause'));
      await tester.scrollUntilVisible(tile, 200);
      expect(find.text('Pause instead of turning off'), findsOneWidget);
      expect(tester.widget<SwitchListTile>(tile).value, isTrue);
      await tester.ensureVisible(tile);
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(of: tile, matching: find.byType(Switch)),
      );
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('vpn_always_on_pause'), isFalse);
      expect(tester.widget<SwitchListTile>(tile).value, isFalse);
      expect(h.bridge.serviceSettings.last.alwaysOnPause, isFalse);
    },
  );
}
