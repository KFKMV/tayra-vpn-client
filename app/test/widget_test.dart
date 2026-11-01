import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';

import 'harness.dart';

void main() {
  testWidgets('sign in by email in Russian, free trial, this device, home', (
    tester,
  ) async {
    late final FakePanel p;
    p = FakePanel()
      ..on('GET /v1/subscription', 200, fixture('subscription_none'))
      ..on(
        'GET /v1/devices',
        200,
        '{"account": {"status": "", "vpn_blocked": false, "paid": false}, "devices": []}',
      )
      ..routes['POST /v1/devices'] = (_) {
        final added =
            jsonDecode(fixture('device_added')) as Map<String, Object?>;
        p.on(
          'GET /v1/devices',
          200,
          jsonEncode({
            'account': {'status': 'trial', 'vpn_blocked': false, 'paid': false},
            'devices': [added['device']],
          }),
        );
        return reply(201, fixture('device_added'));
      };
    var trialOn = false;
    p.routes['POST /v1/trial'] = (_) {
      trialOn = true;
      p.on('GET /v1/subscription', 200, fixture('subscription_active'));
      return reply(201, fixture('trial_started'));
    };
    final h = await harness(settings: {'language': 'ru'}, panel: p);
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    expect(find.text('Вход'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('email')), 'a@example.org');
    await tester.tap(find.byKey(const Key('submit')));
    await tester.pumpAndSettle();
    expect(find.text('Мы отправили код на a@example.org.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('code')), '123456');
    await tester.tap(find.byKey(const Key('submit')));
    await tester.pumpAndSettle();
    expect(p.lastBody('POST /v1/auth/email/verify')['session'], 'app');
    expect(
      find.text('Подписки пока нет. Попробуйте Tayra бесплатно — без карты.'),
      findsOneWidget,
    );
    expect(
      p.requests('GET /v1/subscription').last.headers['Tayra-Device-Id'],
      'a1b2c3d4e5f60718',
    );
    await tester.tap(find.byKey(const Key('start-trial')));
    await tester.pumpAndSettle();
    expect(trialOn, isTrue);
    expect(p.lastBody('POST /v1/trial'), {'device_id': 'a1b2c3d4e5f60718'});
    expect(find.textContaining('Пробный период действует до'), findsOneWidget);
    // Имя устройства — модель телефона, его видно и можно изменить.
    expect(find.widgetWithText(TextField, 'Google Pixel 8'), findsOneWidget);
    await tester.tap(find.byKey(const Key('add-device')));
    await tester.pumpAndSettle();
    expect(p.lastBody('POST /v1/devices'), {
      'name': 'Google Pixel 8',
      'type': 'app',
    });
    expect(find.text('Подключить'), findsOneWidget);
    expect(find.text('Протокол: Авто'), findsOneWidget);
    expect(h.services.account.device!.id, 21);
    expect((h.services.tokens as dynamic).token, 't1');
  });

  testWidgets(
    'connect: AmneziaWG key from the service goes to the panel, the service connects with its feed',
    (tester) async {
      final h = await harness(token: 't', device: deviceRecord());
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      // Лента ждала ключа AmneziaWG: новая пара службы, на панель — только открытый ключ и протокол.
      expect(h.panel.wgKeys, [
        {'public_key': h.bridge.keys.single, 'wg_protocol': 'amneziawg'},
      ]);
      expect(h.services.account.device!.wgPublicKey, h.bridge.keys.single);
      expect(h.services.account.device!.wgProtocol, 'amneziawg');
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, ['wg-key rotate', 'permission', 'connect']);
      // Лента — у службы (уже с пиром), вход выбирает она сама.
      expect(
        utf8.decode(h.bridge.feedAtConnect!),
        contract('native-v1-app-awg-peer'),
      );
      expect(h.panel.wgKeys, hasLength(1));
      expect(find.byKey(const Key('vpn-error')), findsOneWidget);
      expect(
        find.textContaining('does not include the VPN engine'),
        findsOneWidget,
      );
      expect(find.text('Update the app'), findsOneWidget);
    },
  );

  testWidgets(
    'connect while the feed never loaded: its error is shown, nothing sent',
    (tester) async {
      final p = FakePanel()
        ..routes['GET /sub/devtok11'] = (_) => apiError(503, 'http_503');
      final h = await harness(token: 't', device: deviceRecord(), panel: p);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, isNot(contains('connect')));
      expect(find.byType(SnackBar), findsOneWidget);
    },
  );

  testWidgets('theme setting switches the app to dark', (tester) async {
    final h = await harness(token: 't', device: deviceRecord());
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.system,
    );
    await tester.tap(find.byKey(const Key('open-settings')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('theme_mode-dark')),
      200,
    );
    await tester.tap(find.byKey(const Key('theme_mode-dark')));
    await tester.pumpAndSettle();
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.dark,
    );
    expect(h.services.settings.value('theme_mode'), 'dark');
  });
}
