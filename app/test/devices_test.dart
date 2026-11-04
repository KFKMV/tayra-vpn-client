// Экран «Устройства» и вход в личный кабинет: «Добавить устройство» открывает кабинет на подключении нужного вида,
// «Открыть в кабинете» — на странице устройства, возврат из кабинета перечитывает список; переименование — нативно
// (`PATCH /v1/devices/{id}`), тип — значком и подписью; «Личный кабинет» в настройках — начальная страница кабинета.
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';

import 'harness.dart';

String _journal(Harness h) =>
    h.services.log.entries.map((e) => e.message).join('\n');

Future<Harness> _devices(WidgetTester tester, {FakePanel? panel}) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': 'en'},
    panel: panel,
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-subscription')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-devices')));
  await tester.pumpAndSettle();
  return h;
}

/// Уход в Custom Tab и возврат: состояния жизненного цикла по порядку, как у Android.
void _awayAndBack(WidgetTester tester) {
  for (final st in [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.paused,
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(st);
  }
}

/// Список устройств образца с ещё одним устройством [extra].
String _withDevice(Map<String, Object?> extra) {
  final j = jsonDecode(fixture('devices')) as Map<String, Object?>;
  return jsonEncode({
    ...j,
    'devices': [...j['devices']! as List, extra],
  });
}

Map<String, Object?> _device(int id, String name, String type, [String? wg]) =>
    {
      'id': id,
      'name': name,
      'type': type,
      'wg_protocol': ?wg,
      'settings': <String, Object?>{},
      'exit': null,
      'speed_limit_mbps': null,
      'over_limit': false,
      'last_seen_at': null,
      'created_at': '2026-10-20T10:00:00Z',
    };

void main() {
  testWidgets(
    'Add a device: each kind opens the cabinet at its connection page',
    (tester) async {
      final h = await _devices(tester);
      const kinds = {
        'tv': '/devices/new?kind=tv',
        'router': '/devices/new?kind=router',
        'windows': '/devices/new?kind=windows',
        'macos': '/devices/new?kind=macos',
        'phone': '/devices/new',
      };
      for (final MapEntry(key: kind, value: next) in kinds.entries) {
        await tester.tap(find.byKey(const Key('add-other-device')));
        await tester.pumpAndSettle();
        expect(find.text('What are you connecting?'), findsOneWidget);
        await tester.tap(find.byKey(Key('add-device-$kind')));
        await tester.pumpAndSettle();
        expect(h.panel.lastBody('POST /v1/me/handoff'), {
          'next': next,
        }, reason: kind);
        expect(h.platform.opened.last.path, '/handoff');
      }
      expect(h.platform.opened, hasLength(kinds.length));
      // В журнале — только путь кабинета, без одноразового кода.
      expect(
        _journal(h),
        contains('cabinet opened by a one-time link to /devices/new'),
      );
      expect(_journal(h), isNot(contains('hc1')));
    },
  );

  testWidgets('a closed choice opens nothing', (tester) async {
    final h = await _devices(tester);
    await tester.tap(find.byKey(const Key('add-other-device')));
    await tester.pumpAndSettle();
    await tester.tapAt(const Offset(10, 10));
    await tester.pumpAndSettle();
    expect(h.panel.requests('POST /v1/me/handoff'), isEmpty);
    expect(h.platform.opened, isEmpty);
  });

  testWidgets(
    'Open in My account opens the device page; this device has no such item',
    (tester) async {
      final h = await _devices(tester);
      await tester.tap(find.byKey(const Key('device-menu-11')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('open-device-11')), findsNothing);
      await tester.tapAt(Offset.zero);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('device-menu-12')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-device-12')));
      await tester.pumpAndSettle();
      expect(h.panel.lastBody('POST /v1/me/handoff'), {'next': '/devices/12'});
      expect(h.platform.opened.single.path, '/handoff');
    },
  );

  testWidgets(
    'back from the cabinet: the device list and the subscription are read again',
    (tester) async {
      final p = FakePanel();
      final h = await _devices(tester, panel: p);
      expect(find.byKey(const Key('device-31')), findsNothing);
      await tester.tap(find.byKey(const Key('add-other-device')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('add-device-tv')));
      await tester.pumpAndSettle();
      // В кабинете добавили телевизор (ссылка-подписка).
      p.on(
        'GET /v1/devices',
        200,
        _withDevice(_device(31, 'Living room TV', 'subscription')),
      );
      final lists = p.requests('GET /v1/devices').length;
      final subs = p.requests('GET /v1/subscription').length;
      _awayAndBack(tester);
      await tester.pumpAndSettle();
      expect(p.requests('GET /v1/devices').length, greaterThan(lists));
      expect(p.requests('GET /v1/subscription').length, greaterThan(subs));
      expect(find.byKey(const Key('device-31')), findsOneWidget);
      expect(find.text('Living room TV'), findsOneWidget);
      expect(
        _journal(h),
        contains('back from the cabinet: the device list is read again'),
      );
    },
  );

  testWidgets(
    'type: icon and label by type and wg_protocol; unknown type as is, logged once',
    (tester) async {
      final j = jsonDecode(fixture('devices')) as Map<String, Object?>;
      final p = FakePanel()
        ..on(
          'GET /v1/devices',
          200,
          jsonEncode({
            ...j,
            'devices': [
              ...j['devices']! as List,
              _device(31, 'TV', 'subscription'),
              _device(32, 'Laptop', 'wireguard', 'amneziawg'),
              _device(33, 'Work PC', 'wireguard', 'wireguard'),
              _device(34, 'Watch', 'watch'),
            ],
          }),
        );
      final h = await _devices(tester, panel: p);
      Finder sub(int id, String text) => find.descendant(
        of: find.byKey(Key('device-$id')),
        matching: find.textContaining(text),
      );
      Finder icon(int id, IconData i) => find.descendant(
        of: find.byKey(Key('device-$id')),
        matching: find.byIcon(i),
      );
      expect(sub(11, 'Tayra app'), findsOneWidget);
      expect(icon(11, Icons.smartphone), findsOneWidget);
      expect(sub(12, 'Router'), findsWidgets);
      expect(icon(12, Icons.router_outlined), findsOneWidget);
      await tester.scrollUntilVisible(find.byKey(const Key('device-34')), 200);
      expect(sub(31, 'Subscription link'), findsOneWidget);
      expect(icon(31, Icons.link), findsOneWidget);
      expect(sub(32, 'AmneziaWG'), findsOneWidget);
      expect(icon(32, Icons.vpn_key_outlined), findsOneWidget);
      expect(sub(33, 'WireGuard'), findsOneWidget);
      expect(sub(34, 'watch'), findsOneWidget);
      expect(icon(34, Icons.devices_other), findsOneWidget);
      await tester.pump();
      expect(
        'unknown device type "watch" in the device list'.allMatches(
          _journal(h),
        ),
        hasLength(1),
      );
    },
  );

  testWidgets(
    'kind by client_platform: phone, computer, TV before the type; unknown platform — type only, logged once',
    (tester) async {
      final j = jsonDecode(fixture('devices')) as Map<String, Object?>;
      final p = FakePanel()
        ..on(
          'GET /v1/devices',
          200,
          jsonEncode({
            ...j,
            'devices': [
              ...j['devices']! as List,
              {
                ..._device(41, 'Living room', 'subscription'),
                'client_platform': 'android_tv',
              },
              {
                ..._device(42, 'Laptop', 'subscription'),
                'client_platform': 'windows',
              },
              {
                ..._device(43, 'Fridge', 'subscription'),
                'client_platform': 'tizen',
              },
            ],
          }),
        );
      final h = await _devices(tester, panel: p);
      Finder sub(int id, String text) => find.descendant(
        of: find.byKey(Key('device-$id')),
        matching: find.textContaining(text),
      );
      Finder icon(int id, IconData i) => find.descendant(
        of: find.byKey(Key('device-$id')),
        matching: find.byIcon(i),
      );
      await tester.scrollUntilVisible(find.byKey(const Key('device-43')), 200);
      expect(sub(41, 'TV · Subscription link'), findsOneWidget);
      expect(icon(41, Icons.tv), findsOneWidget);
      expect(sub(42, 'Computer · Subscription link'), findsOneWidget);
      expect(icon(42, Icons.computer), findsOneWidget);
      expect(sub(43, 'Subscription link'), findsOneWidget);
      expect(sub(43, 'TV'), findsNothing);
      expect(sub(43, 'Computer'), findsNothing);
      expect(icon(43, Icons.link), findsOneWidget);
      await tester.pump();
      expect(
        'unknown client_platform "tizen" of device 43'.allMatches(_journal(h)),
        hasLength(1),
      );
    },
  );

  testWidgets(
    'rename another device: PATCH with the name, message, list read again',
    (tester) async {
      final p = FakePanel()..on('PATCH /v1/devices/12', 204, '');
      final h = await _devices(tester, panel: p);
      await tester.tap(find.byKey(const Key('device-menu-12')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('rename-device-12')));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(TextField, 'Router'), findsOneWidget);
      // Пустое имя не сохраняется.
      await tester.enterText(
        find.byKey(const Key('rename-device-field')),
        '  ',
      );
      await tester.pump();
      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('rename-device-save')))
            .onPressed,
        isNull,
      );
      final lists = p.requests('GET /v1/devices').length;
      await tester.enterText(
        find.byKey(const Key('rename-device-field')),
        ' Home router ',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('rename-device-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/12'), {'name': 'Home router'});
      expect(find.text('Renamed to “Home router”'), findsOneWidget);
      expect(p.requests('GET /v1/devices').length, greaterThan(lists));
      expect(_journal(h), contains('device 12 (router) renamed'));
      expect(_journal(h), isNot(contains('Home router')));
    },
  );

  testWidgets(
    'rename refused: text with the limit inside the dialog, the name stays',
    (tester) async {
      final p = FakePanel()
        ..routes['PATCH /v1/devices/12'] = (_) =>
            apiError(400, 'device_name_invalid', {'max': 64});
      await _devices(tester, panel: p);
      await tester.tap(find.byKey(const Key('device-menu-12')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('rename-device-12')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('rename-device-field')),
        'x' * 70,
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('rename-device-save')));
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('The device name must be 1 to 64 characters.'),
        ),
        findsOneWidget,
      );
      expect(find.widgetWithText(TextField, 'x' * 70), findsOneWidget);
    },
  );

  testWidgets(
    'rename this device: the new name is kept in the app device record too',
    (tester) async {
      final p = FakePanel()..on('PATCH /v1/devices/11', 204, '');
      final h = await _devices(tester, panel: p);
      await tester.tap(find.byKey(const Key('device-menu-11')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('rename-device-11')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('rename-device-field')),
        'My Pixel',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('rename-device-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11'), {'name': 'My Pixel'});
      expect(h.services.account.device!.name, 'My Pixel');
      expect((await h.services.account.devices.read())!.name, 'My Pixel');
      expect(h.services.account.device!.configUrl, deviceRecord().configUrl);
    },
  );

  testWidgets('the unchanged name sends nothing', (tester) async {
    final p = FakePanel();
    await _devices(tester, panel: p);
    await tester.tap(find.byKey(const Key('device-menu-12')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('rename-device-12')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('rename-device-save')));
    await tester.pumpAndSettle();
    expect(p.requests('PATCH /v1/devices/12'), isEmpty);
    expect(find.byType(AlertDialog), findsNothing);
  });

  testWidgets('Settings: My account opens the cabinet start page signed in', (
    tester,
  ) async {
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      settings: {'language': 'en'},
    );
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('open-settings')));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Manage your subscription, payments, devices and account settings. Your account opens in a browser without another sign-in.',
      ),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('open-cabinet')));
    await tester.pumpAndSettle();
    expect(h.panel.lastBody('POST /v1/me/handoff'), isEmpty);
    expect(
      h.platform.opened.single.toString(),
      startsWith('https://app.example.net/handoff#code='),
    );
    expect(_journal(h), contains('cabinet opened by a one-time link'));
    expect(_journal(h), isNot(contains('hc1')));
  });
}
