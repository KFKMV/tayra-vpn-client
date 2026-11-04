// VPN передан другому приложению и «Подключаться при включении телефона» (docs/07, «Передача VPN другому приложению» и
// «Подключение при включении телефона»): главный экран без ошибки, «Подключить» снова забирает VPN, предупреждение о
// «Блокировать интернет без VPN», настройка на экране настроек и её передача службе.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

Future<Harness> _home(
  WidgetTester tester, {
  Map<String, String> settings = const {'language': 'en'},
}) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: settings,
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  return h;
}

void main() {
  for (final (lang, state, line, connect) in [
    (
      'en',
      'Android disconnected Tayra VPN',
      'Tayra does not reconnect by itself',
      'Connect',
    ),
    (
      'ru',
      'Android отключил VPN Tayra',
      'Tayra не подключается сама, чтобы не мешать ему',
      'Подключить',
    ),
  ]) {
    testWidgets(
      'handed over ($lang): not an error, the text says what happened, "connect" takes the VPN back',
      (tester) async {
        final h = await _home(tester, settings: {'language': lang});
        h.services.vpn.onStatus(
          vpnStatus(VpnStateKind.disconnected, handedOver: true),
        );
        await tester.pumpAndSettle();
        expect(
          tester.widget<Text>(find.byKey(const Key('vpn-state'))).data,
          state,
        );
        expect(
          tester.widget<Text>(find.byKey(const Key('vpn-handed-over'))).data,
          contains(line),
        );
        expect(find.byKey(const Key('vpn-error')), findsNothing);
        expect(find.text(connect), findsOneWidget);
        // Служба сама не подключается: команд от экрана, пока пользователь не нажал, нет.
        expect(h.bridge.calls, isNot(contains('connect')));

        await tester.tap(find.byKey(const Key('vpn-toggle')));
        await tester.pumpAndSettle();
        expect(h.bridge.calls, containsAllInOrder(['permission', 'connect']));
      },
    );
  }

  testWidgets(
    'handed over with "block internet without VPN": the user is told it does not work',
    (tester) async {
      final h = await _home(tester);
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.disconnected,
          handedOver: true,
          blocking: VpnBlocking(
            active: false,
            allExcept: true,
            apps: 0,
            killSwitch: true,
            problem: 'block_vpn_revoked',
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('vpn-blocking'))).data,
        contains(
          '“Block internet without VPN” is not working while another VPN is on',
        ),
      );
      // Без kill switch («Без интернета») — прежний общий текст.
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.disconnected,
          handedOver: true,
          blocking: VpnBlocking(
            active: false,
            allExcept: false,
            apps: 0,
            killSwitch: false,
            problem: 'block_vpn_revoked',
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('vpn-blocking'))).data,
        startsWith('App blocking is not working'),
      );
    },
  );

  testWidgets('connected again: no hand-over text', (tester) async {
    final h = await _home(tester);
    h.services.vpn.onStatus(vpnStatus(VpnStateKind.connected, since: 1));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('vpn-handed-over')), findsNothing);
  });

  testWidgets(
    'connect when the phone starts: off by default, turned on in the settings and sent to the service',
    (tester) async {
      final h = await harness(token: 't', device: deviceRecord());
      h.services.vpn.syncServiceSettings(h.services.settings);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('vpn_connect_on_boot'), isFalse);
      expect(h.bridge.serviceSettings.last.connectOnBoot, isFalse);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      final tile = find.byKey(const Key('vpn_connect_on_boot'));
      await tester.scrollUntilVisible(tile, 200);
      expect(find.text('Connect VPN when the phone starts'), findsOneWidget);
      expect(
        find.textContaining('Tayra will not replace another active VPN'),
        findsOneWidget,
      );
      expect(tester.widget<SwitchListTile>(tile).value, isFalse);
      await tester.ensureVisible(tile);
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(of: tile, matching: find.byType(Switch)),
      );
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('vpn_connect_on_boot'), isTrue);
      expect(tester.widget<SwitchListTile>(tile).value, isTrue);
      expect(h.bridge.serviceSettings.last.connectOnBoot, isTrue);
      expect(
        h.services.log.entries.map((e) => e.message),
        contains(contains('connect_on_boot=true')),
      );
    },
  );
}
