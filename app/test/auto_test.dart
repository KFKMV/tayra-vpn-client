// «Авто» глазами интерфейса (Ф1-4): замеры и состояние вариантов в панели протоколов, переход с причиной и «Вернуть»,
// отказ выбранного протокола или места с кнопками, журнал переключений. Замеры и подбор делает служба :vpn (Kotlin,
// AutoSelectorTest); здесь её состояние подаёт служба-заглушка.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/account/protocols.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

VpnVariant variant(
  String id,
  String profile,
  String label, {
  String status = '',
  bool? ok,
  int? millis,
  bool place = true,
  String country = 'DE',
  String city = 'Nuremberg',
}) => VpnVariant(
  key: 'de-1/$id',
  node: 'de-1',
  country: country,
  city: city,
  profile: profile,
  profileLabel: label,
  choicePlace: place,
  choiceProtocol: true,
  status: status,
  probeOk: ok,
  probeMillis: millis,
  probeCode: ok == false ? 'probe_failed' : null,
  probeAtMillis: ok == null ? null : 1000,
);

final reality = variant(
  'vless-reality',
  'vless_reality',
  'VLESS Reality',
  ok: true,
  millis: 85,
);
final hy2 = variant('hy2', 'hysteria2', 'Hysteria2', ok: false);
final trojan = variant('trojan-ws', 'trojan', 'Trojan');
final xhttp = variant(
  'vless-xhttp',
  'vless_xhttp',
  'VLESS XHTTP',
  status: 'engine_not_built',
);

VpnSwitch switched() => VpnSwitch(
  atMillis: DateTime.utc(2026, 10, 25, 9, 30).millisecondsSinceEpoch,
  fromLabel: 'Hysteria2',
  fromCountry: 'DE',
  fromCity: 'Nuremberg',
  toLabel: 'VLESS Reality',
  toCountry: 'DE',
  toCity: 'Nuremberg',
  reason: 'check_failed',
  probed: 4,
  answered: 2,
  millis: 85,
  result: 'ok',
);

Future<Harness> home(WidgetTester tester, {FakePanel? panel}) async {
  final h = await harness(token: 't', device: deviceRecord(), panel: panel);
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  return h;
}

void main() {
  test('protocol health from the last probes of the place', () {
    final all = [reality, hy2, trojan, xhttp];
    expect(
      protocolHealth(all, 'vless_reality'),
      const ProtocolHealth(ProtocolHealthKind.working, 85),
    );
    expect(
      protocolHealth(all, 'hysteria2'),
      const ProtocolHealth(ProtocolHealthKind.notResponding),
    );
    expect(
      protocolHealth(all, 'trojan'),
      const ProtocolHealth(ProtocolHealthKind.notChecked),
    );
    expect(
      protocolHealth(all, 'vless_xhttp'),
      const ProtocolHealth(ProtocolHealthKind.unavailable),
    );
    // «Любой VLESS» — лучший из входов VLESS; варианты не выбранного места не считаются.
    expect(protocolHealth(all, 'vless').millis, 85);
    final away = variant(
      'x',
      'tuic',
      'TUIC',
      ok: true,
      millis: 9,
      place: false,
    );
    expect(
      protocolHealth([away], 'tuic'),
      const ProtocolHealth(ProtocolHealthKind.notChecked),
    );
    expect(
      protocolHealth(const [], 'trojan').kind,
      ProtocolHealthKind.notChecked,
    );
  });

  testWidgets(
    'protocol panel: last probe and state of each variant, Auto shows the current one, opening asks a full probe',
    (tester) async {
      final h = await home(tester);
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.connected,
          since: 1,
          current: reality.key,
          variants: [reality, hy2, trojan, xhttp],
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Protocol: Auto · now VLESS Reality'), findsOneWidget);
      await tester.tap(find.byKey(const Key('open-protocols')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, contains('probe-all'));
      String health(String v) =>
          tester.widget<Text>(find.byKey(Key('protocol-health-$v'))).data!;
      expect(health('vless_reality'), 'Works · 85 ms');
      expect(health('hysteria2'), 'Not responding');
      expect(health('trojan'), 'Not checked');
      expect(health('vless_xhttp'), 'Not available in this version of the app');
      expect(find.text('Now VLESS Reality'), findsOneWidget);
      // Итоги полного замера приходят по мере замеров — панель обновляется.
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.connected,
          since: 1,
          current: reality.key,
          variants: [
            reality,
            hy2,
            variant('trojan-ws', 'trojan', 'Trojan', ok: true, millis: 120),
            xhttp,
          ],
        ),
      );
      await tester.pumpAndSettle();
      expect(health('trojan'), 'Works · 120 ms');
    },
  );

  testWidgets(
    'protocol panel: 429 is shown inside the panel with Retry-After, choices wait',
    (tester) async {
      final p = FakePanel();
      p.routes['PATCH /v1/devices/11/settings'] = (_) => reply(
        429,
        '{"error": "too many requests", "code": "rate_limited"}',
        headers: {'retry-after': '30'},
      );
      final h = await home(tester, panel: p);
      await tester.tap(find.byKey(const Key('open-protocols')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('protocol-hysteria2')));
      await tester.pumpAndSettle();
      // Панель открыта, отказ — в ней, а не снекбаром под ней.
      final error = tester
          .widget<Text>(find.byKey(const Key('protocol-error')))
          .data!;
      expect(error, contains('You can try again in'));
      expect(find.byType(SnackBar), findsNothing);
      expect(
        tester
            .widget<ListTile>(find.byKey(const Key('protocol-trojan')))
            .enabled,
        isFalse,
      );
      // Срок прошёл — выбор снова доступен.
      await tester.pump(const Duration(seconds: 31));
      expect(
        tester
            .widget<ListTile>(find.byKey(const Key('protocol-trojan')))
            .enabled,
        isTrue,
      );
      expect(h.services.account.protocol, 'auto');
    },
  );

  testWidgets(
    'connected: the place of the current entry under the state, updated when Auto switches',
    (tester) async {
      final h = await home(tester);
      expect(find.byKey(const Key('vpn-place')), findsNothing);
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.connected,
          since: 1,
          current: reality.key,
          variants: [reality, hy2],
        ),
      );
      await tester.pumpAndSettle();
      String place() =>
          tester.widget<Text>(find.byKey(const Key('vpn-place'))).data!;
      expect(place(), '🇩🇪 Germany · Nuremberg');
      // «Авто» перешло на вход в Хельсинки — строка показывает фактическое место.
      final fi = VpnVariant(
        key: 'fi-1/shadowtls',
        node: 'fi-1',
        country: 'FI',
        city: 'Helsinki',
        profile: 'ss_shadowtls',
        profileLabel: 'Shadowsocks-2022 + ShadowTLS',
        choicePlace: true,
        choiceProtocol: true,
        status: '',
      );
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.connected,
          since: 1,
          current: fi.key,
          variants: [reality, fi],
        ),
      );
      await tester.pumpAndSettle();
      expect(place(), '🇫🇮 Finland · Helsinki');
      h.services.vpn.onStatus(vpnStatus(VpnStateKind.disconnected));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-place')), findsNothing);
    },
  );

  testWidgets('auto switch: the notice says why, Revert asks the service', (
    tester,
  ) async {
    final h = await home(tester);
    h.services.vpn.onStatus(
      vpnStatus(
        VpnStateKind.connected,
        since: 1,
        current: reality.key,
        variants: [reality, hy2],
        revertible: true,
        lastSwitch: switched(),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Hysteria2 · Nuremberg is not responding — switched to VLESS Reality · Nuremberg',
      ),
      findsOneWidget,
    );
    await tester.tap(find.text('Revert'));
    await tester.pumpAndSettle();
    expect(h.bridge.calls, contains('revert'));
    // Вернули (или вариант до перехода больше не доступен) — плашки нет.
    h.services.vpn.onStatus(
      vpnStatus(
        VpnStateKind.connected,
        since: 1,
        current: hy2.key,
        lastSwitch: switched(),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('switch-notice')), findsNothing);
  });

  testWidgets(
    'pinned protocol does not respond: no switch, Choose Auto and Another protocol',
    (tester) async {
      final p = FakePanel()
        ..on(
          'PATCH /v1/devices/11/settings',
          200,
          fixture('settings_change')
              .replaceFirst('"protocol": "hysteria2"', '"protocol": "auto"'),
        );
      final h = await home(tester, panel: p);
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.failed,
          errorCode: 'protocol_not_responding',
          action: ManualAction.pickProtocol,
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.textContaining('The chosen protocol is not responding'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('vpn-other-protocol')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('protocol-auto')), findsOneWidget);
      Navigator.of(tester.element(find.byKey(const Key('protocol-auto'))))
          .pop();
      await tester.pumpAndSettle();
      h.bridge.connects = true;
      await tester.tap(find.byKey(const Key('vpn-protocol-auto')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {'protocol': 'auto'});
      expect(h.bridge.calls.last, 'connect');
      expect(find.byKey(const Key('vpn-error')), findsNothing);
    },
  );

  testWidgets(
    'chosen place does not respond: the app does not leave the country, it offers the Auto location',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/exit',
          200,
          '{"changed": [{"id": 11, "type": "app", "exit": null}]}',
        );
      final h = await home(tester, panel: p);
      h.services.vpn.onStatus(
        vpnStatus(
          VpnStateKind.failed,
          errorCode: 'place_not_responding',
          action: ManualAction.pickPlaceAuto,
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.textContaining('does not move to another country on its own'),
        findsOneWidget,
      );
      h.bridge.connects = true;
      await tester.tap(find.byKey(const Key('vpn-place-auto')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/devices/exit'), {
        'device_ids': [11],
      });
      expect(h.bridge.calls.last, 'connect');
    },
  );

  testWidgets(
    'switch log: newest first with the reason and the probe; the support export includes it',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/11/diagnostics',
          201,
          fixture('diagnostics_saved'),
        );
      final h = await home(tester, panel: p);
      h.bridge.serviceLines.add(
        '2026-10-25T09:00:00.000Z WARN TayraCore: dial 203.0.113.9:443 failed',
      );
      await tester.tap(find.byKey(const Key('open-switch-log')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('switch-log-empty')), findsOneWidget);
      // «Не хранить» (по умолчанию): журнал службы только в памяти — так и написано.
      expect(
        find.text(
          'The log is not kept: only the switches since the VPN service last started are shown. To see earlier ones, choose a period in “Keep the log” in the settings.',
        ),
        findsOneWidget,
      );
      await tester.pageBack();
      await tester.pumpAndSettle();

      h.bridge.switches.addAll([
        VpnSwitch(
          atMillis: DateTime.utc(2026, 10, 25, 9).millisecondsSinceEpoch,
          toLabel: 'Hysteria2',
          toCountry: 'DE',
          toCity: 'Nuremberg',
          reason: 'connect_fastest',
          probed: 5,
          answered: 4,
          millis: 60,
          result: 'ok',
        ),
        switched(),
        VpnSwitch(
          atMillis: DateTime.utc(2026, 10, 25, 10).millisecondsSinceEpoch,
          fromLabel: 'VLESS Reality',
          fromCountry: 'DE',
          fromCity: 'Nuremberg',
          reason: 'check_failed',
          probed: 4,
          answered: 0,
          result: 'no_working_endpoint',
        ),
      ]);
      await tester.tap(find.byKey(const Key('open-switch-log')));
      await tester.pumpAndSettle();
      final titles = tester
          .widgetList<ListTile>(find.byType(ListTile))
          .map((t) => (t.title! as Text).data)
          .toList();
      expect(titles, [
        startsWith('Not switched: No connection option responds'),
        'Hysteria2 · Nuremberg → VLESS Reality · Nuremberg',
        'Connected: Hysteria2 · Nuremberg',
      ]);
      expect(
        find.textContaining('stopped responding · Checked 4, answered 2'),
        findsOneWidget,
      );
      expect(
        find.textContaining('the fastest option · Checked 5, answered 4'),
        findsOneWidget,
      );
      await tester.pageBack();
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-support')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('send-log')));
      await tester.pumpAndSettle();
      final log =
          p.lastBody('POST /v1/devices/11/diagnostics')['log']! as String;
      expect(log, contains('--- vpn service switches (3) ---'));
      // Журнал службы и ядра — тоже, очищенный по шаблонам.
      expect(log, contains('--- vpn service and core log (1 lines) ---'));
      // Журнал службы — со сроком хранения из настройки (по умолчанию «Не хранить», 0: служба отдаёт его из памяти).
      expect(h.bridge.serviceLogRetention, [0]);
      expect(log, contains('WARN TayraCore: dial'));
      expect(log, isNot(contains('203.0.113.9')));
      expect(
        log,
        contains(
          'check_failed: Hysteria2 (DE/Nuremberg) -> VLESS Reality (DE/Nuremberg) probed=4 answered=2 millis=85 result=ok',
        ),
      );
    },
  );

  testWidgets(
    'switch log: with a retention period the current-run note is not shown',
    (tester) async {
      final h = await home(tester);
      await h.services.settings.set('log_retention_days', '7');
      await tester.tap(find.byKey(const Key('open-switch-log')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('switch-log-empty')), findsOneWidget);
      expect(find.byKey(const Key('switch-log-current-run')), findsNothing);
    },
  );

  for (final (lang, texts) in [
    (
      'en',
      {
        'feed': 'Connecting: getting the connection settings…',
        'network': 'Connecting: waiting for the network…',
        'servers': 'Connecting: looking up the servers…',
        'later': 'Connecting…',
      },
    ),
    (
      'ru',
      {
        'feed': 'Подключаемся: получаем параметры подключения…',
        'network': 'Подключаемся: ждём сеть…',
        'servers': 'Подключаемся: ищем адреса серверов…',
        'later': 'Подключаемся…',
      },
    ),
  ]) {
    testWidgets(
      'connecting ($lang): the long step of the service is shown, an unknown one is plain connecting',
      (tester) async {
        final h = await harness(
          token: 't',
          device: deviceRecord(),
          settings: {'language': lang},
        );
        await tester.pumpWidget(TayraApp(services: h.services));
        await tester.pumpAndSettle();
        for (final e in texts.entries) {
          final st = vpnStatus(VpnStateKind.connecting)..connectStep = e.key;
          h.services.vpn.onStatus(st);
          await tester.pump();
          expect(
            tester.widget<Text>(find.byKey(const Key('vpn-state'))).data,
            e.value,
          );
        }
      },
    );
  }
}
