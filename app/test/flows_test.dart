import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/account/google_sign_in.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/screens/home_screen.dart';
import 'package:tayra_vpn/src/screens/switch_log_screen.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';
import 'package:tayra_vpn/src/version.dart';

import 'harness.dart';

/// Приложение с входом и устройством этого телефона (образцы: подписка действует, устройство 11).
Future<Harness> signedIn(
  WidgetTester tester, {
  FakePanel? panel,
  bool device = true,
  String lang = 'en',
}) async {
  final h = await harness(
    token: 't',
    device: device ? deviceRecord() : null,
    settings: {'language': lang},
    panel: panel,
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  return h;
}

void main() {
  testWidgets('trial network limit: text with the time and Link Telegram', (
    tester,
  ) async {
    final p = FakePanel()
      ..on('GET /v1/subscription', 200, fixture('subscription_none'))
      ..on('POST /v1/trial', 429, fixture('error_trial_network_limit'))
      ..on(
        'POST /v1/me/telegram/link',
        200,
        '{"url": "https://t.me/tayra_bot?start=link_abc", "expires_at": "2026-10-24T10:10:00Z"}',
      );
    final h = await signedIn(tester, panel: p, device: false);
    await tester.tap(find.byKey(const Key('start-trial')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Free trials are temporarily limited'),
      findsOneWidget,
    );
    expect(find.textContaining('2025'), findsNothing);
    expect(find.textContaining('2026'), findsOneWidget);
    await tester.tap(find.byKey(const Key('link-telegram')));
    await tester.pumpAndSettle();
    expect(h.platform.external.single.host, 't.me');
  });

  // Полевой скриншот 30.10.2026: подписка закончилась, а под «Подключить» — красное «нет сервера, к которому эта версия
  // может подключиться». Теперь «Подключить» недоступна, ошибки нет, причину объясняет карточка «Подписка закончилась».
  testWidgets(
    'expired subscription: Connect is disabled, no error, the renew card explains',
    (tester) async {
      final p = FakePanel()
        ..on(
          'GET /v1/subscription',
          200,
          fixture('subscription_active')
              .replaceFirst('"status": "active"', '"status": "expired"'),
        );
      await signedIn(tester, panel: p);
      expect(find.byKey(const Key('expired')), findsOneWidget);
      final toggle = tester.widget<FilledButton>(
        find.byKey(const Key('vpn-toggle')),
      );
      expect(toggle.onPressed, isNull);
      expect(find.byKey(const Key('vpn-error')), findsNothing);
    },
  );

  testWidgets('trial reason from the panel: its text and Choose a plan', (
    tester,
  ) async {
    final p = FakePanel()
      ..on(
        'GET /v1/subscription',
        200,
        fixture('subscription_none').replaceFirst(
          '"trial": {"available": true, "reason": null}',
          '"trial": {"available": false, "reason": "device_used"}',
        ),
      );
    await signedIn(tester, panel: p, device: false);
    expect(find.byKey(const Key('trial-reason')), findsOneWidget);
    expect(
      find.textContaining('already been used on this device'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('choose-plan')), findsOneWidget);
  });

  testWidgets(
    'no device identifier: the trial is refused with its text, not requested',
    (tester) async {
      final p = FakePanel()
        ..on('GET /v1/subscription', 200, fixture('subscription_none'));
      final h = await harness(token: 't', panel: p);
      h.platform.identityValue = null;
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(
        p.requests('GET /v1/subscription').last.headers['Tayra-Device-Id'],
        isNull,
      );
      await tester.tap(find.byKey(const Key('start-trial')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining("could not read this device's identifier"),
        findsOneWidget,
      );
      expect(p.requests('POST /v1/trial'), isEmpty);
    },
  );

  testWidgets(
    'reinstall: continue on the existing app device with a new token',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/11/app-token',
          200,
          fixture('app_token_rotated'),
        );
      final h = await signedIn(tester, panel: p, device: false);
      expect(find.text('Is this device already on the list?'), findsOneWidget);
      expect(find.text('This is a new device'), findsOneWidget);
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('existing-11')),
          matching: find.text('Continue on this device'),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Continue on “Google Pixel 8”?'), findsOneWidget);
      await tester.tap(find.byKey(const Key('reuse-confirm')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/devices/11/app-token'), {
        'rotate_keys': true,
      });
      expect(p.requests('POST /v1/devices'), isEmpty);
      expect(h.services.account.device!.configUrl.path, '/sub/devtok11b');
      expect(find.byKey(const Key('vpn-toggle')), findsOneWidget);
    },
  );

  testWidgets(
    'device limit 409: text with the limit and Manage devices opens the cabinet',
    (tester) async {
      final p = FakePanel()
        ..routes['POST /v1/devices'] = (_) =>
            apiError(409, 'device_limit_reached', {'limit': 5});
      final h = await signedIn(tester, panel: p, device: false);
      await tester.tap(find.byKey(const Key('add-device')));
      await tester.pumpAndSettle();
      expect(find.textContaining('Your plan allows 5 devices'), findsOneWidget);
      await tester.tap(find.byKey(const Key('manage-devices')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/me/handoff'), {'next': '/devices'});
      expect(h.platform.opened.single.path, '/handoff');
    },
  );

  testWidgets(
    'places: order, city names, busy, speed, paid only; choosing a city',
    (tester) async {
      final p = FakePanel()
        ..routes['POST /v1/devices/exit'] = (_) => reply(
          200,
          '{"changed": [{"id": 11, "type": "app", "exit": {"country": "DE", "city": "Nuremberg"}}]}',
        );
      final h = await signedIn(tester, panel: p, lang: 'ru');
      expect(find.text('⚡ Авто — самый быстрый'), findsOneWidget);
      await tester.tap(find.byKey(const Key('open-places')));
      await tester.pumpAndSettle();
      final order = [
        for (final w in tester.widgetList<ListTile>(find.byType(ListTile)))
          if (w.key case ValueKey<String>(:final value)
              when value.startsWith('country-'))
            value,
      ];
      expect(order, ['country-DE', 'country-FI', 'country-US']);
      expect(find.text('Нюрнберг'), findsOneWidget);
      // Скорость сервера пользователю не показывается (решение 25.11.2026).
      expect(find.textContaining('Мбит/с'), findsNothing);
      expect(find.text('Перегружен'), findsOneWidget);
      expect(find.text('В платной версии'), findsOneWidget);
      expect(find.text('🇩🇪 Германия'), findsOneWidget);
      // Города без перевода — по-английски.
      expect(find.text('Helsinki'), findsOneWidget);
      // Перегруженный город выбрать нельзя.
      expect(
        tester
            .widget<ListTile>(find.byKey(const Key('city-DE-Frankfurt')))
            .enabled,
        isFalse,
      );
      p.on(
        'GET /v1/devices',
        200,
        fixture('devices').replaceFirst(
          '"exit": null',
          '"exit": {"country": "DE", "city": "Nuremberg", "city_local": {"ru": "Нюрнберг"}, "available": true}',
        ),
      );
      await tester.tap(find.byKey(const Key('city-DE-Nuremberg')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/devices/exit'), {
        'device_ids': [11],
        'country': 'DE',
        'city': 'Nuremberg',
      });
      expect(find.text('Место выхода в интернет: Нюрнберг'), findsOneWidget);
      expect(find.text('🇩🇪 Нюрнберг'), findsOneWidget);
      expect(h.services.account.deviceInfo!.exit!.city, 'Nuremberg');
    },
  );

  testWidgets('trial: only Auto, other places are grey', (tester) async {
    final p = FakePanel()
      ..on(
        'GET /v1/subscription',
        200,
        fixture('subscription_active')
            .replaceFirst('"status": "active"', '"status": "trial"'),
      )
      ..on(
        'GET /v1/servers',
        200,
        fixture('servers').replaceFirst(
          '"can_choose_server": true',
          '"can_choose_server": false',
        ),
      );
    await signedIn(tester, panel: p);
    await tester.tap(find.byKey(const Key('open-places')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('trial-only-auto')), findsOneWidget);
    expect(
      tester.widget<ListTile>(find.byKey(const Key('country-DE'))).enabled,
      isFalse,
    );
    expect(
      tester
          .widget<ListTile>(find.byKey(const Key('city-DE-Nuremberg')))
          .enabled,
      isFalse,
    );
  });

  testWidgets(
    'protocol panel: profiles of the place from the feed, choice saved as a device setting',
    (tester) async {
      final p = FakePanel()
        ..on('PATCH /v1/devices/11/settings', 200, fixture('settings_change'));
      await signedIn(tester, panel: p);
      await tester.tap(find.byKey(const Key('open-protocols')));
      await tester.pumpAndSettle();
      // Лента: DE Nuremberg — Reality, XHTTP, Trojan, Hysteria2 и AmneziaWG (пир есть: ключ отправлен при входе на
      // главный экран); FI — ShadowTLS. Место «Авто» — все ноды.
      for (final v in [
        'auto',
        'vless_reality',
        'vless_xhttp',
        'trojan',
        'hysteria2',
        'shadowsocks',
        'amneziawg',
      ]) {
        expect(find.byKey(Key('protocol-$v')), findsOneWidget, reason: v);
      }
      expect(find.byKey(const Key('protocol-vless')), findsNothing);
      expect(find.text('Not checked'), findsWidgets);
      await tester.tap(find.byKey(const Key('protocol-hysteria2')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'protocol': 'hysteria2',
      });
      // Выключенная заодно настройка — заголовком из описания `GET /v1/settings`, не ключом.
      expect(find.text('Also turned off: Instant updates'), findsOneWidget);
      expect(
        find.text('Protocol: Hysteria2 · chosen manually'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'place without the pinned protocol: protocol becomes Auto and it is said',
    (tester) async {
      final pinned = fixture('devices')
          .replaceFirst('"protocol": "auto"', '"protocol": "vless_xhttp"');
      final p = FakePanel()
        ..on('GET /v1/devices', 200, pinned)
        ..on(
          'POST /v1/devices/exit',
          200,
          '{"changed": [{"id": 11, "type": "app", "exit": {"country": "FI", "city": "Helsinki"}}]}',
        )
        ..on(
          'PATCH /v1/devices/11/settings',
          200,
          fixture('settings_change')
              .replaceFirst('"protocol": "hysteria2"', '"protocol": "auto"')
              .replaceFirst('["push_updates"]', '[]'),
        );
      await signedIn(tester, panel: p);
      expect(
        find.text('Protocol: VLESS XHTTP · chosen manually'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('open-places')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('city-FI-Helsinki')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {'protocol': 'auto'});
      expect(
        find.text(
          'VLESS XHTTP is not available in Helsinki, so the protocol is now Auto.',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'device settings by the panel spec: toggle, enum, list, switched_off and removed',
    (tester) async {
      final p = FakePanel()
        ..on('PATCH /v1/devices/11/settings', 200, fixture('settings_change'));
      await signedIn(tester, panel: p);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-device-settings')));
      await tester.pumpAndSettle();
      expect(find.text('Local network bypasses VPN'), findsOneWidget);
      expect(find.byKey(const Key('setting-client_list')), findsNothing);
      await tester.tap(find.byKey(const Key('setting-lan_bypass')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'lan_bypass': false,
      });
      expect(
        find.textContaining('Also turned off: Instant updates'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Removed from “Outside VPN”: example.com'),
        findsOneWidget,
      );
    },
  );

  testWidgets('settings conflict 400: the text of the code, nothing saved', (
    tester,
  ) async {
    final p = FakePanel()
      ..routes['PATCH /v1/devices/11/settings'] = (_) =>
          apiError(400, 'settings_conflict', {'keys': 'vpn_apps, vpn_apps_on'});
    await signedIn(tester, panel: p);
    await tester.tap(find.byKey(const Key('open-settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('open-device-settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('setting-lan_bypass')));
    await tester.pumpAndSettle();
    // Настройки названы заголовками из GET /v1/settings, а не ключами.
    expect(
      find.text(
        'These settings cannot be combined: “Apps through VPN”, “Only selected apps through VPN”. Change one of them.',
      ),
      findsOneWidget,
    );
  });

  testWidgets(
    'subscription: status, periods, no auto-renewal; Pay opens checkout by a one-time link',
    (tester) async {
      final h = await signedIn(tester);
      await tester.tap(find.byKey(const Key('open-subscription')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Subscription is active until'),
        findsOneWidget,
      );
      expect(find.text('Devices: 2 of 5'), findsOneWidget);
      expect(find.byKey(const Key('no-autorenew')), findsOneWidget);
      // Тарифы — под сводкой подписки.
      await tester.scrollUntilVisible(find.byKey(const Key('plan-4')), 200);
      expect(find.text('12 months'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('pay-3')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('pay-3')));
      await tester.pumpAndSettle();
      expect(h.panel.lastBody('POST /v1/me/handoff'), {
        'next': '/checkout?plan_id=3&from=app',
      });
      expect(
        h.platform.opened.single.toString(),
        startsWith('https://app.example.net/handoff#code='),
      );
      // Код одноразовой ссылки в журнал не попадает.
      expect(
        h.services.log.entries.map((e) => e.message).join('\n'),
        isNot(contains('hc1')),
      );
    },
  );

  testWidgets(
    'payment return by App Link refreshes the subscription and opens it',
    (tester) async {
      final h = await signedIn(tester);
      final before = h.panel.requests('GET /v1/subscription').length;
      h.platform.links.add(
        'https://app.example.net/app-return/payment?payment=42',
      );
      await tester.pumpAndSettle();
      expect(
        h.panel.requests('GET /v1/subscription').length,
        greaterThan(before),
      );
      expect(find.text('Subscription'), findsWidgets);
      expect(find.byKey(const Key('subscription-status')), findsOneWidget);
      // Чужой адрес — не наш возврат.
      h.platform.links.add(
        'https://evil.example.com/app-return/payment?payment=1',
      );
      await tester.pumpAndSettle();
      expect(
        h.services.log.entries.last.message,
        contains('not a cabinet return path'),
      );
    },
  );

  testWidgets(
    'protocol panel: “Saving…” while the panel answers, the panel can still be closed',
    (tester) async {
      final gate = Completer<void>();
      final p = FakePanel()
        ..on('PATCH /v1/devices/11/settings', 200, fixture('settings_change'));
      p.holds['PATCH /v1/devices/11/settings'] = gate.future;
      await signedIn(tester, panel: p);
      await tester.tap(find.byKey(const Key('open-protocols')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('protocol-hysteria2')));
      await tester.pump();
      expect(find.byKey(const Key('protocol-saving')), findsOneWidget);
      expect(find.text('Saving…'), findsOneWidget);
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('protocol-saving')), findsNothing);
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'protocol': 'hysteria2',
      });
    },
  );

  testWidgets(
    '426 client_update_required: update banner with the download link, VPN screen stays',
    (tester) async {
      final p = FakePanel()
        ..on(
          'PATCH /v1/devices/11/settings',
          426,
          fixture('error_client_update_required'),
        );
      final h = await signedIn(tester, panel: p);
      expect(find.byKey(const Key('update-banner')), findsNothing);
      await tester.tap(find.byKey(const Key('open-protocols')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('protocol-trojan')));
      await tester.pumpAndSettle();
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update-banner')), findsOneWidget);
      expect(find.textContaining('build 140 or newer'), findsWidgets);
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('update-banner')),
          matching: find.text('Update the app'),
        ),
      );
      await tester.pumpAndSettle();
      expect(h.platform.external.single.host, 'dl.example.net');
    },
  );

  testWidgets('Telegram sign-in through the cabinet bridge and App Link return', (
    tester,
  ) async {
    final p = FakePanel()
      ..on('GET /v1/subscription', 200, fixture('subscription_none'))
      ..on(
        'POST /v1/auth/telegram/widget',
        200,
        '{"token": "tg1", "user_id": 7, "expires_at": "2026-11-23T10:00:00Z"}',
      );
    final h = await harness(panel: p);
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('telegram')));
    await tester.pumpAndSettle();
    final bridge = h.platform.opened.single;
    expect(bridge.path, '/login/telegram-app');
    final state = bridge.queryParameters['state']!;
    expect(find.byKey(const Key('telegram-waiting')), findsOneWidget);
    // Ответ с чужим state — отказ без запроса.
    String link(String st) {
      final enc = base64Url
          .encode(
            utf8.encode(
              jsonEncode({'id': 5, 'auth_date': 1700000000, 'hash': 'h'}),
            ),
          )
          .replaceAll('=', '');
      return 'https://app.example.net/app-return/telegram?tg_state=$st#tgAuthResult=$enc';
    }

    h.platform.links.add(link(newAppState()));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('belongs to another sign-in attempt'),
      findsOneWidget,
    );
    expect(p.requests('POST /v1/auth/telegram/widget'), isEmpty);
    await tester.tap(find.byKey(const Key('telegram')));
    await tester.pumpAndSettle();
    final state2 = h.platform.opened.last.queryParameters['state']!;
    expect(state2, isNot(state));
    h.platform.links.add(link(state2));
    await tester.pumpAndSettle();
    expect(p.lastBody('POST /v1/auth/telegram/widget'), {
      'id': 5,
      'auth_date': 1700000000,
      'hash': 'h',
      'session': 'app',
    });
    expect(h.services.sessionToken, 'tg1');
    expect(find.byKey(const Key('no-subscription')), findsOneWidget);
  });

  testWidgets('Google sign-in: Custom Tab with PKCE and App Link return', (
    tester,
  ) async {
    final p = FakePanel()
      ..on('GET /v1/subscription', 200, fixture('subscription_none'))
      ..on(
        'POST /v1/auth/google/start',
        200,
        '{"url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=x", "expires_at": "2026-11-23T10:10:00Z"}',
      )
      ..on(
        'POST /v1/auth/google/finish',
        200,
        '{"token": "g1", "user_id": 7, "expires_at": "2027-04-23T10:00:00Z"}',
      );
    final h = await harness(panel: p);
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('google')));
    await tester.pumpAndSettle();
    expect(h.platform.opened.single.host, 'accounts.google.com');
    expect(find.byKey(const Key('google-waiting')), findsOneWidget);
    final start = p.lastBody('POST /v1/auth/google/start');
    expect(start['client'], 'app');
    String link(String state) =>
        'https://app.example.net/app-return/google#google_result=R1&google_state=$state';
    // Ответ с чужим state — отказ без обмена кода.
    h.platform.links.add(link(newAppState()));
    await tester.pumpAndSettle();
    expect(find.textContaining('belongs to another attempt'), findsOneWidget);
    expect(p.requests('POST /v1/auth/google/finish'), isEmpty);
    await tester.tap(find.byKey(const Key('google')));
    await tester.pumpAndSettle();
    final again = p.lastBody('POST /v1/auth/google/start');
    expect(again['state'], isNot(start['state']));
    h.platform.links.add(link(again['state']! as String));
    await tester.pumpAndSettle();
    final finish = p.lastBody('POST /v1/auth/google/finish');
    expect(finish['result'], 'R1');
    expect(finish['session'], 'app');
    // Верификатор — тот, от которого панели передан S256.
    expect(
      pkceChallenge(finish['code_verifier']! as String),
      again['code_challenge'],
    );
    expect(h.services.sessionToken, 'g1');
    expect(find.byKey(const Key('no-subscription')), findsOneWidget);
  });

  testWidgets('Google sign-in: an account with this email needs the email code', (
    tester,
  ) async {
    final p = FakePanel()
      ..on(
        'POST /v1/auth/google/start',
        200,
        '{"url": "https://accounts.google.com/x", "expires_at": "2026-11-23T10:10:00Z"}',
      )
      ..routes['POST /v1/auth/google/finish'] = (_) =>
          apiError(409, 'google_link_required', {'email': 'owner@example.com'});
    final h = await harness(panel: p);
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('google')));
    await tester.pumpAndSettle();
    final st = p.lastBody('POST /v1/auth/google/start')['state']! as String;
    h.platform.links.add(
      'https://app.example.net/app-return/google#google_result=R&google_state=$st',
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('owner@example.com'), findsWidgets);
    final email = tester.widget<TextField>(find.byKey(const Key('email')));
    expect(email.controller!.text, 'owner@example.com');
    expect(h.services.sessionToken, isNull);
  });

  testWidgets('session_required: back to sign-in with the text', (
    tester,
  ) async {
    final p = FakePanel()
      ..routes['GET /v1/me'] = (_) => apiError(401, 'session_required');
    final h = await signedIn(tester, panel: p);
    expect(find.byKey(const Key('email')), findsOneWidget);
    expect(find.text('Your session has ended. Sign in again.'), findsOneWidget);
    expect(h.services.sessionToken, isNull);
    expect(h.services.account.device, isNull);
  });

  testWidgets(
    'support: the log goes redacted, its number is shown; share gives the same text',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/11/diagnostics',
          201,
          fixture('diagnostics_saved'),
        );
      final h = await signedIn(tester, panel: p);
      h.services.log.info(
        'probe of 203.0.113.7 and node.example.net with key AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoq',
      );
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-support')));
      await tester.pumpAndSettle();
      expect(find.text('@tayra_support'), findsOneWidget);
      await tester.tap(find.byKey(const Key('send-log')));
      await tester.pumpAndSettle();
      final sent = p.lastBody('POST /v1/devices/11/diagnostics');
      expect(sent['client_version'], '$appVersionName ($appVersionCode)');
      final log = sent['log']! as String;
      expect(log, isNot(contains('203.0.113.7')));
      expect(log, isNot(contains('node.example.net')));
      expect(log, isNot(contains('AAAAC3NzaC1lZDI1NTE5')));
      expect(log, contains('[ipv4]'));
      expect(find.textContaining('D-7K3QPA'), findsOneWidget);
      await tester.tap(find.byKey(const Key('share-log')));
      await tester.pumpAndSettle();
      expect(h.platform.shared.single, isNot(contains('203.0.113.7')));
    },
  );

  testWidgets(
    'support on windows: the saved log stays on the screen with open folder until the next save',
    (tester) async {
      final h = await signedIn(tester);
      h.platform.savedPath =
          '/home/user/Downloads/tayra-log-$appVersionCode.txt';
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-support')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('share-log')));
      await tester.pumpAndSettle();
      // Строка не исчезает сама (раньше — сообщение на 8 с, кнопку владелец не увидел, полевой отчёт 0.9.3+25).
      await tester.pump(const Duration(seconds: 30));
      expect(find.byKey(const Key('log-saved')), findsOneWidget);
      expect(
        find.text('Log saved: tayra-log-$appVersionCode.txt'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('log-open-folder')));
      await tester.pumpAndSettle();
      expect(h.platform.external.last, Uri.directory('/home/user/Downloads'));
      expect(
        h.services.log.entries.map((e) => e.message),
        contains('log folder opened'),
      );
      // Папку открыть нечем — текст ошибки и строка журнала, а не тишина.
      h.platform.noAppFor.add('file');
      await tester.tap(find.byKey(const Key('log-open-folder')));
      await tester.pumpAndSettle();
      expect(
        find.text(
          'There is no app to open the link. Install or turn on a browser.',
        ),
        findsOneWidget,
      );
      expect(
        h.services.log.entries.map((e) => e.message),
        contains('log folder is not opened: browser_unavailable'),
      );
      // Новое сохранение, окно закрыто без файла — прежней строки нет.
      h.platform.savedPath = null;
      await tester.tap(find.byKey(const Key('share-log')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('log-saved')), findsNothing);
    },
  );

  testWidgets(
    'account: settings with effective reason, sessions, invite link',
    (tester) async {
      final p = FakePanel()
        ..on('GET /v1/me/settings', 200, fixture('account_settings'))
        ..on('GET /v1/me/sessions', 200, fixture('sessions'))
        ..on('POST /v1/me/sessions/close-others', 200, '{"closed": 1}')
        ..on('GET /v1/me/referral', 200, fixture('referral'))
        ..on(
          'POST /v1/me/referral',
          201,
          fixture('referral')
              .replaceFirst('"code": null', '"code": "K7M2Q9XA"'),
        );
      await signedIn(tester, panel: p);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-account')));
      await tester.pumpAndSettle();
      expect(find.text('a@example.org'), findsOneWidget);
      expect(find.textContaining('Telegram is not linked'), findsOneWidget);
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-sessions')),
        100,
      );
      await tester.ensureVisible(find.byKey(const Key('open-sessions')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-sessions')));
      await tester.pumpAndSettle();
      expect(find.text('Tayra app 0.1.0'), findsOneWidget);
      expect(find.text('Firefox, Linux'), findsOneWidget);
      await tester.tap(find.byKey(const Key('close-others')));
      await tester.pumpAndSettle();
      expect(find.text('Signed out on 1 device'), findsOneWidget);
      await tester.pageBack();
      // Сообщение внизу закрывает нижние строки — ждём, пока оно уйдёт.
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-invite')),
        100,
      );
      await tester.ensureVisible(find.byKey(const Key('open-invite')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-invite')));
      await tester.pumpAndSettle();
      expect(find.textContaining('you both get 7 more days'), findsOneWidget);
      await tester.tap(find.byKey(const Key('invite-create')));
      await tester.pumpAndSettle();
      expect(
        find.text('https://app.example.net/invite/K7M2Q9XA'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'account deletion: warning with the date, code, scheduled, cancel',
    (tester) async {
      final p = FakePanel()
        ..on('GET /v1/me/settings', 200, fixture('account_settings'))
        ..on('GET /v1/me/deletion', 200, '{"deletion": null}')
        ..on('POST /v1/me/deletion/start', 200, fixture('deletion_start_email'))
        ..on('POST /v1/me/deletion', 200, fixture('deletion_scheduled'))
        ..on(
          'DELETE /v1/me/deletion',
          200,
          fixture('deletion_scheduled')
              .replaceFirst('"scheduled"', '"cancelled"'),
        );
      await signedIn(tester, panel: p);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-account')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-delete')),
        100,
      );
      await tester.ensureVisible(find.byKey(const Key('open-delete')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-delete')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('delete-start')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('delete-warning')), findsOneWidget);
      expect(
        find.text('Confirmation code sent: a***@example.org.'),
        findsOneWidget,
      );
      await tester.enterText(find.byKey(const Key('delete-code')), '12345678');
      await tester.tap(find.byKey(const Key('delete-confirm')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/me/deletion'), {
        'request': 'dreq1',
        'code': '12345678',
      });
      expect(find.byKey(const Key('delete-scheduled')), findsOneWidget);
      await tester.tap(find.byKey(const Key('delete-cancel')));
      await tester.pumpAndSettle();
      expect(p.requests('DELETE /v1/me/deletion'), hasLength(1));
      expect(find.text('Deletion cancelled.'), findsOneWidget);
    },
  );

  testWidgets('feed messages: over device limit', (tester) async {
    final over = contract(
      'native-v1-app-trojan-pinned',
    ).replaceFirst('"over_device_limit": false', '"over_device_limit": true');
    final p = FakePanel()
      ..routes['GET /sub/devtok11'] = (_) => reply(200, over);
    await signedIn(tester, panel: p);
    expect(find.byKey(const Key('over-limit')), findsOneWidget);
  });

  testWidgets('block report queue is flushed when home refreshes', (
    tester,
  ) async {
    final p = FakePanel()
      ..on(
        'POST /v1/devices/11/block-reports',
        201,
        '{"report_id": "8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f", "duplicate": false}',
      );
    final h = await harness(token: 't', device: deviceRecord(), panel: p);
    await h.services.reports.add(
      11,
      BlockReport(
        reportId: '8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f',
        checkedAt: DateTime.now().toUtc(),
        clientVersion: '0.1.0 (1)',
        networkType: 'wifi',
        entry: ReportEntry(
          node: 'de-1',
          endpointId: 'e1',
          protocol: 'vless',
          serverName: '',
        ),
        checks: [
          for (var i = 1; i <= 6; i++) CheckResult(check: i, result: 'skipped'),
        ],
        verdict: 'undetermined',
        fallback: '',
      ),
    );
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    expect(p.requests('POST /v1/devices/11/block-reports'), hasLength(1));
    expect(await h.services.reports.length, 0);
  });

  // Полевой журнал 26.10.2026 (Samsung S23, 0.1.0 (1)): запрос ленты самой службы падал за миллисекунды
  // (SocketException), сохранённой ленты после установки нет — первое «Подключить» кончалось ошибкой.
  testWidgets(
    'connect without a service feed: the interface fetches it, hands it over and connects once',
    (tester) async {
      final h = await signedIn(tester);
      h.bridge
        ..saved = null
        ..savedEtag = null
        ..serviceFeedUnreachable = true
        ..connects = true;
      h.bridge.controller!.onFeed(
        FeedState(fromCache: false, viaReserve: false),
      );
      await tester.pumpAndSettle();
      expect(h.services.account.feedBody, isNull);
      h.bridge.calls.clear();
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, ['hand-feed', 'permission', 'connect']);
      expect(h.bridge.handed, hasLength(1));
      expect(h.bridge.feedAtConnect, h.bridge.handed.single);
      expect(h.bridge.connectFailures, isEmpty);
      final log = h.services.log.entries.map((e) => '$e').join('\n');
      expect(
        log,
        contains(
          'the interface fetches it with its own API client and hands it over',
        ),
      );
      expect(
        log,
        contains(
          'feed handed over to the vpn service: connecting once with it',
        ),
      );
    },
  );

  testWidgets(
    'connect without any feed: the error is shown and goes to the switch log of the service',
    (tester) async {
      final p = FakePanel();
      final h = await signedIn(tester, panel: p);
      h.bridge
        ..saved = null
        ..savedEtag = null
        ..serviceFeedUnreachable = true;
      h.bridge.controller!.onFeed(
        FeedState(fromCache: false, viaReserve: false),
      );
      // Адреса подписок не отвечают и клиенту интерфейса.
      p.reachable = (u) => !u.path.startsWith('/sub/');
      await tester.pumpAndSettle();
      h.bridge.calls.clear();
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, isNot(contains('connect')));
      expect(h.bridge.connectFailures, ['network']);
    },
  );

  test(
    'protocol label: Auto and a manually chosen protocol read differently',
    () async {
      final ru = await AppLocalizations.delegate.load(const Locale('ru'));
      String title(String v) =>
          v == 'ss_shadowtls' ? 'Shadowsocks-2022 + ShadowTLS' : v;
      expect(
        protocolLabel(ru, 'ss_shadowtls', 'VLESS Reality', title),
        'Протокол: Shadowsocks-2022 + ShadowTLS · выбран вручную',
      );
      expect(
        protocolLabel(ru, 'auto', 'VLESS Reality', title),
        'Протокол: Авто · сейчас VLESS Reality',
      );
      expect(protocolLabel(ru, 'auto', null, title), 'Протокол: Авто');
    },
  );

  test(
    'switch log lines: failed connects carry the code and the text shown',
    () {
      final lines = switchLogLines([
        VpnSwitch(
          atMillis: 0,
          reason: 'connect_failed',
          probed: 0,
          answered: 0,
          result: 'feed_missing',
        ),
        VpnSwitch(
          atMillis: 0,
          reason: 'connect_manual',
          probed: 1,
          answered: 1,
          result: 'ok',
          toLabel: 'Shadowsocks-2022 + ShadowTLS',
        ),
      ], shown: (code) => 'text of $code');
      expect(
        lines[0],
        endsWith('result=feed_missing shown="text of feed_missing"'),
      );
      expect(lines[1], endsWith('result=ok'));
    },
  );
}
