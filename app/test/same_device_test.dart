// Тот же телефон — то же устройство (VPN-system docs/04) и экран «Подписка»: панель узнаёт телефон по Tayra-Device-Id
// и возвращает прежнее устройство (вход по почте — POST /v1/devices, вход через бота — install-mark), приложение
// переходит на него и говорит об этом; в «Подписке» — имя тарифа периода, одна валюта, без «скидки 0», переход к
// устройствам и удаление лишнего, нижний отступ над панелью навигации.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/account/device_store.dart';
import 'package:tayra_vpn/src/app.dart';

import 'harness.dart';

const _androidId = 'a1b2c3d4e5f60718';
const _reusedText = 'This device was already in the account — continuing on it';

String _journal(Harness h) =>
    h.services.log.entries.map((e) => e.message).join('\n');

void main() {
  testWidgets(
    'email sign-in on the same phone: the panel returns the earlier device, the app says so',
    (tester) async {
      final p = FakePanel()
        ..on('POST /v1/devices', 200, fixture('device_reused'));
      final h = await harness(
        token: 't',
        settings: {'language': 'en'},
        panel: p,
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('add-device')));
      await tester.pumpAndSettle();
      expect(
        p.requests('POST /v1/devices').single.headers['Tayra-Device-Id'],
        _androidId,
      );
      expect(h.services.account.device!.id, 11);
      expect(h.services.account.device!.name, 'Pixel 8');
      expect(h.bridge.source!.configUrl, contains('/sub/devtok11b'));
      expect(find.text(_reusedText), findsOneWidget);
      // Отметка уже сверена этим ответом: install-mark за этот запуск не нужен.
      expect(p.requests('POST /v1/devices/11/install-mark'), isEmpty);
      final journal = _journal(h);
      expect(journal, contains('app device 11 reused'));
      expect(journal, isNot(contains(_androidId)));
      expect(journal, isNot(contains('devtok11b')));
    },
  );

  testWidgets(
    'after the bot sign-in: the package device gives way to the earlier device of this phone',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/21/install-mark',
          200,
          fixture('install_mark_reused'),
        );
      p.routes['GET /sub/devtok11c'] = p.routes['GET /sub/devtok11']!;
      // Устройство 21 — из упаковки бота (так его записывает adoptBootstrap).
      final h = await harness(
        token: 'boot-session',
        device: AppDeviceRecord(
          id: 21,
          name: 'Android',
          configUrl: Uri.parse(
            'https://sub.example.net/sub/devtok21?format=native-v1',
          ),
        ),
        settings: {'language': 'en'},
        panel: p,
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      final mark = p.requests('POST /v1/devices/21/install-mark').single;
      expect(mark.headers['Tayra-Device-Id'], _androidId);
      expect(h.services.account.device!.id, 11);
      expect(h.bridge.source!.configUrl, contains('/sub/devtok11c'));
      expect(find.text(_reusedText), findsOneWidget);
      // Подписка читается после отметки: число устройств — уже без устройства упаковки.
      final order = [
        for (final r in p.seen) '${r.method} ${r.url.path}',
      ].where((x) => x.contains('install-mark') || x == 'GET /v1/subscription');
      expect(order.first, 'POST /v1/devices/21/install-mark');
      final journal = _journal(h);
      expect(journal, contains('gave way to the earlier device 11'));
      expect(journal, isNot(contains(_androidId)));
      expect(journal, isNot(contains('devtok11c')));
    },
  );

  testWidgets(
    'install mark: a failure is retried at the next refresh, a duplicate is not merged',
    (tester) async {
      final p = FakePanel();
      p.routes['POST /v1/devices/11/install-mark'] = (_) =>
          apiError(503, 'http_503');
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'en'},
        panel: p,
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(_journal(h), contains('retried at the next refresh'));
      final failed = p.requests('POST /v1/devices/11/install-mark').length;
      expect(failed, greaterThan(0));
      p.on(
        'POST /v1/devices/11/install-mark',
        200,
        '{"device_id": 11, "result": "duplicate", "reused": false}',
      );
      await tester.runAsync(h.services.account.refresh);
      await tester.pumpAndSettle();
      expect(
        p.requests('POST /v1/devices/11/install-mark'),
        hasLength(failed + 1),
      );
      expect(h.services.account.device!.id, 11);
      expect(find.text(_reusedText), findsNothing);
      expect(_journal(h), contains('duplicates are not merged'));
      // Ответ получен — за этот запуск больше не шлётся.
      await tester.runAsync(h.services.account.refresh);
      expect(
        p.requests('POST /v1/devices/11/install-mark'),
        hasLength(failed + 1),
      );
    },
  );

  testWidgets(
    'subscription: plan names in periods, one currency, no zero discount, devices list with removal',
    (tester) async {
      final p = FakePanel()
        ..on('GET /v1/plans', 200, '''
{"plans": [
  {"id": 3, "code": "standard_1m", "tier": "standard", "months": 1, "period_days": 30, "devices": 5, "family": false,
   "prices": [{"currency": "EUR", "amount": 299, "exponent": 2, "per_month": 299, "discount_percent": 0},
              {"currency": "USD", "amount": 399, "exponent": 2, "per_month": 399, "discount_percent": 0}]},
  {"id": 5, "code": "standard_3m", "tier": "standard", "months": 3, "period_days": 90, "devices": 5, "family": false,
   "prices": [{"currency": "USD", "amount": 999, "exponent": 2, "per_month": 333, "discount_percent": 16}]},
  {"id": 6, "code": "standard_12m", "tier": "standard", "months": 12, "period_days": 365, "devices": 5, "family": false,
   "prices": [{"currency": "EUR", "amount": 2999, "exponent": 2, "per_month": 250, "discount_percent": 0}]}
]}''')
        ..on('DELETE /v1/devices/12', 204, '');
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'en'},
        panel: p,
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-subscription')));
      await tester.pumpAndSettle();

      // Период с тарифом из списка — его имя; тарифа нет в продаже — код и строка в журнале.
      expect(find.textContaining('1 month: '), findsOneWidget);
      expect(find.textContaining('standard_1m'), findsNothing);
      expect(find.textContaining('standard_2m: '), findsOneWidget);
      expect(
        _journal(h),
        contains('"standard_2m" is not among the plans on sale'),
      );
      // Одна валюта (USD, как в кабинете), скидка — только ненулевая. Тарифы — под сводкой подписки.
      await tester.scrollUntilVisible(
        find.text(r'up to 5 devices · $9.99 · $3.33 per month · Save 16%'),
        200,
      );
      expect(find.text(r'up to 5 devices · $3.99'), findsOneWidget);
      expect(
        find.text(r'up to 5 devices · $9.99 · $3.33 per month · Save 16%'),
        findsOneWidget,
      );
      expect(find.textContaining('€2.99'), findsNothing);
      expect(find.textContaining('Save 0%'), findsNothing);
      // Цены в USD нет — первая валюта панели и строка в журнале.
      expect(find.textContaining('€29.99'), findsOneWidget);
      expect(_journal(h), contains('plan standard_12m has no USD price'));

      // «Устройства: 2 из 5» ведёт к списку; лишнее удаляется, это устройство — нет.
      // Обратно к началу: «Устройства» — в сводке наверху.
      await tester.drag(find.byType(ListView).last, const Offset(0, 3000));
      await tester.pumpAndSettle();
      expect(find.text('Devices: 2 of 5'), findsOneWidget);
      await tester.tap(find.byKey(const Key('open-devices')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('device-11')), findsOneWidget);
      expect(find.byKey(const Key('remove-device-11')), findsNothing);
      expect(
        find.descendant(
          of: find.byKey(const Key('device-11')),
          matching: find.textContaining('This device'),
        ),
        findsOneWidget,
      );
      // У этого устройства в меню — только «Переименовать».
      await tester.tap(find.byKey(const Key('device-menu-11')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('rename-device-11')), findsOneWidget);
      expect(find.byKey(const Key('remove-device-11')), findsNothing);
      expect(find.byKey(const Key('open-device-11')), findsNothing);
      await tester.tapAt(Offset.zero);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('device-menu-12')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('remove-device-12')));
      await tester.pumpAndSettle();
      expect(find.text('Remove “Router”?'), findsOneWidget);
      await tester.tap(find.byKey(const Key('remove-device-confirm')));
      await tester.pumpAndSettle();
      expect(p.requests('DELETE /v1/devices/12'), hasLength(1));
      expect(find.text('“Router” removed'), findsOneWidget);
      expect(
        _journal(h),
        contains('device 12 (router) removed from the account'),
      );
    },
  );

  testWidgets(
    'subscription: the last plan card stays above the system navigation bar',
    (tester) async {
      final ratio = tester.view.devicePixelRatio;
      tester.view.padding = FakeViewPadding(bottom: 48 * ratio);
      tester.view.viewPadding = FakeViewPadding(bottom: 48 * ratio);
      addTearDown(tester.view.reset);
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'en'},
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-subscription')));
      await tester.pumpAndSettle();
      final list = find.byType(ListView).last;
      expect(
        (tester.widget<ListView>(list).padding! as EdgeInsets).bottom,
        16 + 48,
      );
      await tester.drag(list, const Offset(0, -3000));
      await tester.pumpAndSettle();
      final last = tester.getRect(find.byKey(const Key('plan-4')));
      final screen = tester.view.physicalSize.height / ratio;
      expect(last.bottom, lessThanOrEqualTo(screen - 48));
    },
  );
}
