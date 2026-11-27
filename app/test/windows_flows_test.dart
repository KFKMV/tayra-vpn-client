// Сценарии Ф1 на Windows (docs/01, «Сценарии Ф1»; docs/08, этап W2): тот же интерфейс с платформой Windows
// ([PlatformFeatures.windows]) и настоящим PipeVpnBridge к заглушке службы TayraVpn (windows_fake_service.dart): вход,
// устройство компьютера (идентификатор и модель — от службы), адрес ленты и ключ WireGuard — службе, лента для экранов —
// от службы, «Подключить» — через службу, выход — device.clear; второй пользователь Windows VPN владельца не управляет;
// настройки без функций Android; журнал службы — в выгрузку для поддержки.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/account/device_store.dart';
import 'package:tayra_vpn/src/account/google_sign_in.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';
import 'windows_fake_service.dart';

/// Панель: подписки нет, пробный период доступен; устройство добавляется (device_added, id 21).
FakePanel _newAccountPanel() {
  late final FakePanel p;
  p = FakePanel()
    ..on('GET /v1/subscription', 200, fixture('subscription_none'))
    ..on(
      'GET /v1/devices',
      200,
      '{"account": {"status": "", "vpn_blocked": false, "paid": false}, "devices": []}',
    )
    ..routes['POST /v1/devices'] = (_) {
      final added = jsonDecode(fixture('device_added')) as Map<String, Object?>;
      final device = {
        ...added['device']! as Map<String, Object?>,
        'name': 'LENOVO 20XW',
      };
      p.on(
        'GET /v1/devices',
        200,
        jsonEncode({
          'account': {'status': 'trial', 'vpn_blocked': false, 'paid': false},
          'devices': [device],
        }),
      );
      return reply(201, jsonEncode({...added, 'device': device}));
    };
  p.routes['POST /v1/trial'] = (_) {
    p.on('GET /v1/subscription', 200, fixture('subscription_active'));
    return reply(201, fixture('trial_started'));
  };
  return p;
}

/// Браузер, вернувшийся на loopback приложения: запрос сокетом (HttpClient в тестах виджетов подменён и отвечает 400).
/// Ответ — код статуса и тело.
Future<(int, String)> _browserGet(Uri url) async {
  final sock = await Socket.connect(url.host, url.port);
  sock.write(
    'GET ${url.path}${url.hasQuery ? '?${url.query}' : ''} HTTP/1.1\r\n'
    'Host: ${url.host}:${url.port}\r\nConnection: close\r\n\r\n',
  );
  await sock.flush();
  final text = await utf8.decoder.bind(sock).join();
  sock.destroy();
  final status = int.parse(text.split(' ')[1]);
  return (status, text.substring(text.indexOf('\r\n\r\n') + 4));
}

Future<void> _signInByEmail(WidgetTester tester) async {
  await tester.enterText(find.byKey(const Key('email')), 'a@example.org');
  await tester.tap(find.byKey(const Key('submit')));
  await tester.pumpAndSettle();
  await tester.enterText(find.byKey(const Key('code')), '123456');
  await tester.tap(find.byKey(const Key('submit')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'windows: email sign-in, trial and the device of this computer, feed and key through the service, connect, sign out',
    (tester) async {
      final p = _newAccountPanel();
      final svc = FakeWindowsService(p.client());
      final h = await windowsHarness(panel: p, service: svc);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await _signInByEmail(tester);
      // Идентификатор устройства — от службы: один пробный период на компьютер.
      expect(
        p.requests('GET /v1/subscription').last.headers['Tayra-Device-Id'],
        windowsDeviceId,
      );
      await tester.tap(find.byKey(const Key('start-trial')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/trial'), {'device_id': windowsDeviceId});
      // Имя устройства — производитель и модель компьютера от службы.
      expect(find.widgetWithText(TextField, 'LENOVO 20XW'), findsOneWidget);
      await tester.tap(find.byKey(const Key('add-device')));
      await tester.pumpAndSettle();
      expect(p.lastBody('POST /v1/devices'), {
        'name': 'LENOVO 20XW',
        'type': 'app',
      });
      expect(
        p.requests('POST /v1/devices').last.headers['Tayra-Device-Id'],
        windowsDeviceId,
      );
      // Адрес ленты — службе сам, без команды администратора; этот пользователь — владелец.
      expect(
        svc.feedUrl,
        'https://sub.example.net/sub/devtok21?format=native-v1',
      );
      expect(svc.owner, windowsUserA);
      expect(h.services.vpn.owner.value, VpnOwner.self);
      // Лента — запросом службы; она ждала ключа AmneziaWG: открытый ключ службы — на панель, лента перечитана.
      expect(p.wgKeys, [
        {'public_key': svc.keys.single, 'wg_protocol': 'amneziawg'},
      ]);
      expect(utf8.decode(svc.feed!), contract('native-v1-app-awg-peer'));
      expect(h.services.account.feed, isNotNull);
      expect(find.text('Connect'), findsOneWidget);
      expect(find.byKey(const Key('protocol-label')), findsOneWidget);
      // Журнала переключений и правил приложений Android на главном экране Windows нет.
      expect(find.byKey(const Key('open-switch-log')), findsNothing);
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('connect'));
      expect(h.services.vpn.value.state, VpnStateKind.connected);
      expect(find.text('Disconnect'), findsOneWidget);
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(svc.state, 'disconnected');
      // Выход: сессия закрыта, устройство службы удалено (device.clear) — компьютер свободен.
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      // Сообщение о пробном периоде закрывает низ экрана: убрать его.
      h.services.messenger.currentState!.clearSnackBars();
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(find.byKey(const Key('sign-out')), 200);
      await tester.ensureVisible(find.byKey(const Key('sign-out')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('sign-out')));
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('device.clear'));
      expect(svc.feedUrl, isNull);
      expect(svc.owner, isNull);
      expect(find.byKey(const Key('email')), findsOneWidget);
    },
  );

  testWidgets(
    'windows: Telegram — the widget and Google over the loopback, the bot sign-in as the fallback',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/auth/telegram/bot-login/start',
          200,
          '{"request": "rq1", "url": "https://t.me/tayra_login_bot?start=login_abc", "expires_at": "2099-01-01T00:00:00Z"}',
        )
        ..on(
          'POST /v1/auth/telegram/bot-login/poll',
          200,
          '{"token": "t2", "user_id": 7, "expires_at": "2026-11-23T10:00:00Z"}',
        );
      final h = await windowsHarness(
        panel: p,
        service: FakeWindowsService(p.client()),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      // Решение 01.11.2026: на Windows есть и Telegram-виджет, и Google (ответ — на loopback приложения).
      expect(find.byKey(const Key('telegram')), findsOneWidget);
      expect(find.byKey(const Key('google')), findsOneWidget);
      expect(find.byKey(const Key('google-unavailable')), findsNothing);
      await tester.tap(find.byKey(const Key('telegram-bot')));
      await tester.pumpAndSettle();
      expect(h.platform.external.single.host, 't.me');
      expect(find.byKey(const Key('bot-waiting')), findsOneWidget);
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(h.services.sessionToken, 't2');
      expect(p.lastBody('POST /v1/auth/telegram/bot-login/poll'), {
        'request': 'rq1',
        'session': 'app',
      });
    },
  );

  testWidgets('windows: Google over the loopback of the app (RFC 8252)', (
    tester,
  ) async {
    final p = FakePanel()
      ..on(
        'POST /v1/auth/google/start',
        200,
        '{"url": "https://accounts.google.com/o/oauth2/v2/auth?state=x", "expires_at": "2099-01-01T00:00:00Z"}',
      )
      ..on(
        'POST /v1/auth/google/finish',
        200,
        '{"token": "tg", "user_id": 7, "expires_at": "2026-11-23T10:00:00Z"}',
      );
    final h = await windowsHarness(
      panel: p,
      service: FakeWindowsService(p.client()),
    );
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    await tester.runAsync(() async {
      await tester.tap(find.byKey(const Key('google')));
      for (var i = 0; i < 50 && h.platform.opened.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    });
    expect(h.platform.opened.single.host, 'accounts.google.com');
    final start = p.lastBody('POST /v1/auth/google/start');
    final back = Uri.parse(start['redirect_uri']! as String);
    expect(back.scheme, 'http');
    expect(back.host, '127.0.0.1');
    expect(back.path, '/tayra-sign-in');
    expect(back.port, greaterThanOrEqualTo(1024));
    // Браузер возвращается на loopback с кодом итога и state — один запрос, страница «вернитесь в приложение».
    late String page;
    late int status;
    await tester.runAsync(() async {
      (status, page) = await _browserGet(
        back.replace(
          queryParameters: {
            'google_result': 'r1',
            'google_state': start['state']! as String,
          },
        ),
      );
      for (var i = 0; i < 50 && h.services.sessionToken == null; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    });
    await tester.pumpAndSettle();
    expect(status, 200);
    expect(page, contains('Go back to the Tayra app window'));
    expect(h.services.sessionToken, 'tg');
    final fin = p.lastBody('POST /v1/auth/google/finish');
    expect(fin['result'], 'r1');
    expect(
      pkceChallenge(fin['code_verifier']! as String),
      start['code_challenge'],
    );
    // Слушатель закрыт после одного запроса.
    await tester.runAsync(() async {
      await expectLater(_browserGet(back), throwsA(isA<SocketException>()));
    });
  });

  testWidgets(
    'windows: link Google in the account over the loopback of the app (decision 02.11.2026)',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/me/google/link',
          200,
          '{"url": "https://accounts.google.com/o/oauth2/v2/auth?state=x", "expires_at": "2099-01-01T00:00:00Z"}',
        )
        ..on(
          'POST /v1/me/google',
          200,
          '{"outcome": "linked", "email": "a@gmail.com"}',
        );
      final h = await windowsHarness(
        panel: p,
        service: FakeWindowsService(p.client()),
        token: 't',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-account')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('link-google')), findsOneWidget);
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const Key('link-google')));
        for (var i = 0; i < 50 && h.platform.opened.isEmpty; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      });
      expect(h.platform.opened.single.host, 'accounts.google.com');
      final start = p.lastBody('POST /v1/me/google/link');
      final back = Uri.parse(start['redirect_uri']! as String);
      expect(back.host, '127.0.0.1');
      expect(back.path, '/tayra-sign-in');
      late int status;
      await tester.runAsync(() async {
        (status, _) = await _browserGet(
          back.replace(
            queryParameters: {
              'google_result': 'r9',
              'google_state': start['state']! as String,
            },
          ),
        );
        for (
          var i = 0;
          i < 50 && p.requests('POST /v1/me/google').isEmpty;
          i++
        ) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      });
      await tester.pumpAndSettle();
      expect(status, 200);
      final fin = p.lastBody('POST /v1/me/google');
      expect(fin['result'], 'r9');
      expect(
        pkceChallenge(fin['code_verifier']! as String),
        start['code_challenge'],
      );
      expect([
        for (final e in h.services.log.entries) e.message,
      ], contains('google linked: linked'));
    },
  );

  test('windows: the device of the bot package gets the model of this computer when the panel answers again', () async {
    final p = FakePanel();
    final svc = FakeWindowsService(p.client());
    final h = await windowsHarness(panel: p, service: svc, token: 't');
    final a = h.services.account;
    final list = jsonDecode(fixture('devices')) as Map<String, Object?>;
    final devices = (list['devices']! as List<Object?>)
        .cast<Map<String, Object?>>();
    devices.first
      ..['id'] = 21
      ..['name'] = 'Android';
    p.on('GET /v1/devices', 200, jsonEncode(list));
    p.on('PATCH /v1/devices/21', 204, '');
    await a.adoptBootstrap(
      record: AppDeviceRecord(
        id: 21,
        name: 'Android',
        configUrl: Uri.parse(
          'https://sub.example.net/sub/devtok21?format=native-v1',
        ),
      ),
      feedBody: Uint8List.fromList(
        utf8.encode('{"schema_version":1,"nodes":[]}'),
      ),
      apiEndpoints: const [],
      subEndpoints: const [],
    );
    expect(a.device!.modelNamePending, isTrue);
    await a.refresh();
    expect(p.lastBody('PATCH /v1/devices/21'), {'name': 'LENOVO 20XW'});
    expect(a.device!.name, 'LENOVO 20XW');
    expect(a.device!.modelNamePending, isFalse);
    // Один раз: следующее обновление имя не трогает.
    await a.refresh();
    expect(p.requests('PATCH /v1/devices/21'), hasLength(1));
    // Пользователь успел переименовать устройство — имя остаётся.
    await a.adoptBootstrap(
      record: AppDeviceRecord(
        id: 21,
        name: 'Android',
        configUrl: Uri.parse(
          'https://sub.example.net/sub/devtok21?format=native-v1',
        ),
      ),
      feedBody: Uint8List.fromList(
        utf8.encode('{"schema_version":1,"nodes":[]}'),
      ),
      apiEndpoints: const [],
      subEndpoints: const [],
    );
    devices.first['name'] = 'Work laptop';
    p.on('GET /v1/devices', 200, jsonEncode(list));
    await a.refresh();
    expect(p.requests('PATCH /v1/devices/21'), hasLength(1));
    expect(a.device!.name, 'Work laptop');
    expect(a.device!.modelNamePending, isFalse);
  });

  testWidgets(
    'windows: Telegram widget over the loopback of the app, a foreign state is refused',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/auth/telegram/app/start',
          200,
          '{"attempt": "a1", "url": "https://app.example.net/login/telegram-app?attempt=a1", "expires_at": "2099-01-01T00:00:00Z"}',
        )
        ..on(
          'POST /v1/auth/telegram/app/finish',
          200,
          '{"token": "tt", "user_id": 7, "expires_at": "2026-11-23T10:00:00Z"}',
        );
      final h = await windowsHarness(
        panel: p,
        service: FakeWindowsService(p.client()),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      Future<Map<String, Object?>> startAndReturn(
        String Function(Map<String, Object?>) state,
      ) async {
        h.platform.opened.clear();
        late Map<String, Object?> start;
        await tester.runAsync(() async {
          await tester.tap(find.byKey(const Key('telegram')));
          for (var i = 0; i < 50 && h.platform.opened.isEmpty; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 20));
          }
          start = p.lastBody('POST /v1/auth/telegram/app/start');
          final back = Uri.parse(start['redirect_uri']! as String);
          await _browserGet(
            back.replace(
              queryParameters: {'code': 'k1', 'state': state(start)},
            ),
          );
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettle();
        return start;
      }

      // Чужой state — отказ без обмена кода.
      await startAndReturn((_) => 'other-state-0123456789');
      expect(h.platform.opened.single.path, '/login/telegram-app');
      expect(p.requests('POST /v1/auth/telegram/app/finish'), isEmpty);
      expect(h.services.sessionToken, isNull);
      expect(find.byKey(const Key('email')), findsOneWidget);
      // Свой state — обмен кода с верификатором: вход.
      final start = await startAndReturn((s) => s['state']! as String);
      expect(h.services.sessionToken, 'tt');
      final fin = p.lastBody('POST /v1/auth/telegram/app/finish');
      expect(fin['code'], 'k1');
      expect(fin['session'], 'app');
      expect(
        pkceChallenge(fin['code_verifier']! as String),
        start['code_challenge'],
      );
    },
  );

  testWidgets(
    'windows: the second user may disconnect only while the kill switch holds without a tunnel',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = 'https://sub.example.net/sub/devtok11?format=native-v1'
        ..state = 'failed'
        ..errorCode = 'no_working_endpoint'
        ..killSwitch = 'holding';
      // B не вошёл (интернета для входа нет): карточка — на экране входа.
      final h = await windowsHarness(
        panel: p,
        service: svc,
        user: windowsUserB,
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-other-owner-holding')), findsOneWidget);
      expect(
        find.textContaining('has closed the internet on this computer'),
        findsOneWidget,
      );
      final button = find.descendant(
        of: find.byKey(const Key('vpn-other-owner-holding')),
        matching: find.text('Disconnect'),
      );
      expect(
        tester
            .widget<TextButton>(
              find.ancestor(of: button, matching: find.byType(TextButton)),
            )
            .onPressed,
        isNotNull,
      );
      await tester.tap(button);
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserB), contains('disconnect'));
      expect(svc.killSwitch, 'off');
      expect(svc.owner, windowsUserA);
      // Блокировки нет — снова только пояснение, без кнопки.
      expect(find.byKey(const Key('vpn-other-owner-holding')), findsNothing);
      expect(find.byKey(const Key('vpn-other-owner')), findsOneWidget);
    },
  );

  testWidgets(
    'windows: the owner sees «Disconnect» while the kill switch holds after a failure',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = 'https://sub.example.net/sub/devtok11?format=native-v1'
        ..state = 'failed'
        ..errorCode = 'no_working_endpoint'
        ..killSwitch = 'holding';
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-other-owner-holding')), findsNothing);
      await tester.tap(find.byKey(const Key('vpn-hold-disconnect')));
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('disconnect'));
      expect(svc.killSwitch, 'off');
      expect(find.byKey(const Key('vpn-hold-disconnect')), findsNothing);
    },
  );

  testWidgets(
    'windows: the internet is closed since the computer started — warning line and «Disconnect» returns the internet',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = 'https://sub.example.net/sub/devtok11?format=native-v1'
        ..state = 'failed'
        ..errorCode = 'network_unavailable'
        ..killSwitch = 'holding'
        ..killSwitchReason = 'boot_connect';
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      final l = await AppLocalizations.delegate.load(const Locale('en'));
      expect(find.text(l.homeKillSwitchBootHolding), findsOneWidget);
      expect(find.text(l.homeKillSwitchHolding), findsNothing);
      await tester.tap(find.byKey(const Key('vpn-hold-disconnect')));
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('disconnect'));
      expect(svc.killSwitch, 'off');
      expect(find.byKey(const Key('vpn-hold-disconnect')), findsNothing);
      expect(find.text(l.homeKillSwitchBootHolding), findsNothing);
    },
  );

  // Полевой отчёт 07.11.2026 (0.9.3+25): после перезагрузки kill switch NordVPN закрывал TCP программ без VPN, а экран
  // говорил только «Сервис недоступен из этой сети». Служба видит это проверкой сети мимо туннеля (direct_net): экран
  // объясняет, что соединения блокирует другая программа (direct_tcp_blocked); проверок блокировок у службы Windows нет —
  // итоги у неё не запрашиваются (без строки ERROR в журнале).
  testWidgets(
    'windows: another program blocks connections without the vpn — the home screen says so',
    (tester) async {
      final p = FakePanel()..reachable = (_) => false;
      final svc = FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = 'https://sub.example.net/sub/devtok11?format=native-v1'
        ..feed = Uint8List.fromList(
          utf8.encode(contract('native-v1-app-trojan-pinned')),
        )
        ..directNet = {
          'result': 'tcp_blocked',
          'at_ms': 1700000000003,
          'blockers': ['NordVPN'],
        };
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      final l = await AppLocalizations.delegate.load(const Locale('en'));
      final card = find.byKey(const Key('api-rescue'));
      expect(card, findsOneWidget);
      expect(
        find.descendant(
          of: card,
          matching: find.text(l.errorDirectTcpBlockedBy('NordVPN')),
        ),
        findsOneWidget,
      );
      expect(find.text(l.homeApiUnreachable), findsNothing);
      // Сохранённая лента есть: «Подключить и повторить» остаётся.
      expect(
        find.descendant(of: card, matching: find.text(l.actionConnectAndRetry)),
        findsOneWidget,
      );
      // Имён программ служба не нашла — общий текст.
      svc
        ..directNet = {
          'result': 'tcp_blocked',
          'at_ms': 1700000000004,
          'blockers': <String>[],
        }
        ..publish();
      await tester.pumpAndSettle();
      expect(find.text(l.errorDirectTcpBlocked), findsOneWidget);
      // Фильтр снят, а панель всё равно не отвечает: прежний текст «Сервис недоступен из этой сети».
      svc
        ..directNet = {
          'result': 'feed_unreachable',
          'at_ms': 1700000000005,
          'blockers': <String>[],
        }
        ..publish();
      await tester.pumpAndSettle();
      expect(find.text(l.homeApiUnreachable), findsOneWidget);
      expect(find.text(l.errorDirectTcpBlocked), findsNothing);
      final messages = [for (final e in h.services.log.entries) e.message];
      expect(
        messages,
        contains(
          contains(
            'api: no address answers and the vpn service sees tcp blocked on this computer (tcp_blocked (other programs: NordVPN))',
          ),
        ),
      );
      expect(messages, contains('api: the local tcp block is no longer shown'));
      expect(
        messages,
        contains(
          'block reports: not taken from the vpn service: windows has no block checks in the service (in the plan)',
        ),
      );
      expect(messages.where((m) => m.contains('blockReports')), isEmpty);
    },
  );

  testWidgets(
    'windows: log retention of the app goes to the service of the owner',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client())..owner = windowsUserA;
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'en', 'log_retention_days': '7'},
      );
      h.services.vpn.syncServiceSettings(h.services.settings);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(svc.retentionDays, 7);
      await h.services.settings.set('log_retention_days', '0');
      await tester.pumpAndSettle();
      expect(svc.retentionDays, 0);
    },
  );

  test('windows: the start feed of the bot package goes to the service only with the panel signature', () async {
    final p = FakePanel();
    final svc = FakeWindowsService(p.client());
    final h = await windowsHarness(panel: p, service: svc);
    final a = h.services.account;
    final feed = utf8.encode('{"schema_version":1,"nodes":[]}');
    final record = AppDeviceRecord(
      id: 31,
      name: 'Android',
      configUrl: Uri.parse(
        'https://sub.example.net/sub/boot31?format=native-v1',
      ),
    );
    final exp = DateTime.utc(2099, 1, 1);
    List<String> lines() => [for (final e in h.services.log.entries) e.message];
    // Подпись есть — feed.start с байтами ленты как есть, сроком в секундах и подписью.
    await a.adoptBootstrap(
      record: record,
      feedBody: Uint8List.fromList(feed),
      apiEndpoints: const [],
      subEndpoints: const [],
      feedSignature: 'c2ln',
      expiresAt: exp,
    );
    expect(svc.feedUrl, record.configUrl.toString());
    expect(svc.startFeed, {
      'feed': base64.encode(feed),
      'expires': exp.millisecondsSinceEpoch ~/ 1000,
      'sig': 'c2ln',
    });
    expect(svc.feed, feed);
    expect(
      lines(),
      contains(contains('the start feed signed by the panel is taken')),
    );
    // Подписи нет (панель без ключа) — ленты службе нет, строка журнала.
    svc.startFeed = null;
    await a.adoptBootstrap(
      record: record,
      feedBody: Uint8List.fromList(feed),
      apiEndpoints: const [],
      subEndpoints: const [],
    );
    expect(svc.startFeed, isNull);
    expect(
      lines(),
      contains(contains('the panel did not sign the start feed')),
    );
    // В сборке службы нет ключа — тоже вход без стартовой ленты, строкой журнала.
    svc.startFeedFails = 'start_feed_off';
    await a.adoptBootstrap(
      record: record,
      feedBody: Uint8List.fromList(feed),
      apiEndpoints: const [],
      subEndpoints: const [],
      feedSignature: 'c2ln',
      expiresAt: exp,
    );
    expect(
      lines(),
      contains(
        contains('has no panel key for the start feed (start_feed_off)'),
      ),
    );
    // Подпись не сошлась — вход не состоялся (ошибка с кодом службы), как отказ службы Android.
    svc.startFeedFails = 'start_feed_signature_invalid';
    await expectLater(
      a.adoptBootstrap(
        record: record,
        feedBody: Uint8List.fromList(feed),
        apiEndpoints: const [],
        subEndpoints: const [],
        feedSignature: 'c2ln',
        expiresAt: exp,
      ),
      throwsA(
        isA<VpnCommandError>().having(
          (e) => e.code,
          'code',
          'start_feed_signature_invalid',
        ),
      ),
    );
  });

  testWidgets(
    'windows: a second Windows user cannot control the VPN of the device owner',
    (tester) async {
      final p = _newAccountPanel();
      final svc = FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = 'https://sub.example.net/sub/devtok11?format=native-v1'
        ..state = 'connected'
        ..killSwitch = 'on'
        ..since = 1700000000000;
      // Пользователь B входит в свой аккаунт: устройство компьютера уже у A — его не заводят, пробного периода нет.
      final h = await windowsHarness(
        panel: p,
        service: svc,
        user: windowsUserB,
        token: 'tb',
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(h.services.vpn.owner.value, VpnOwner.other);
      expect(find.byKey(const Key('vpn-other-owner')), findsOneWidget);
      expect(find.byKey(const Key('add-device')), findsNothing);
      expect(find.byKey(const Key('start-trial')), findsNothing);
      expect(p.requests('POST /v1/devices'), isEmpty);
      // Идентификатора компьютера второй пользователь не получает: пробный период компьютера не тратится.
      expect(
        p.requests('GET /v1/subscription').last.headers['Tayra-Device-Id'],
        isNull,
      );
      expect(svc.owner, windowsUserA);
    },
  );

  testWidgets(
    'windows: the second user with their own device record sees the state and cannot connect or disconnect',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client())
        ..owner = windowsUserA
        ..feedUrl = 'https://sub.example.net/sub/devtok21?format=native-v1'
        ..state = 'connected'
        ..killSwitch = 'on'
        ..since = 1700000000000;
      final h = await windowsHarness(
        panel: p,
        service: svc,
        user: windowsUserB,
        token: 'tb',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      // Состояние VPN компьютера видно, кнопка недоступна, причина — сверху.
      expect(h.services.vpn.value.state, VpnStateKind.connected);
      expect(find.byKey(const Key('vpn-other-owner')), findsOneWidget);
      expect(
        find.textContaining('set up by another Windows user'),
        findsOneWidget,
      );
      final toggle = tester.widget<FilledButton>(
        find.byKey(const Key('vpn-toggle')),
      );
      expect(toggle.onPressed, isNull);
      // Попытки, которые интерфейс сделал сам (адрес ленты при запуске, лента), служба отклонила: ничего не изменилось.
      expect(svc.callsOf(windowsUserB), contains('device.set'));
      expect(svc.callsOf(windowsUserB), isNot(contains('connect')));
      expect(svc.callsOf(windowsUserB), isNot(contains('disconnect')));
      expect(
        svc.feedUrl,
        'https://sub.example.net/sub/devtok21?format=native-v1',
      );
      expect(svc.owner, windowsUserA);
      expect(svc.state, 'connected');
      expect(
        [for (final e in h.services.log.entries) e.message],
        contains('feed source is not passed to the vpn service: vpn_not_owner'),
      );
    },
  );

  testWidgets(
    'windows settings: Android-only items hidden or unavailable with a reason; local settings and app rules note',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client());
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('open-leak-protection')), findsNothing);
      expect(find.byKey(const Key('open-background')), findsNothing);
      // «Подключать VPN при включении компьютера» (W3) — та же настройка, текст Windows.
      expect(
        find.descendant(
          of: find.byKey(const Key('vpn_connect_on_boot')),
          matching: find.text('Connect when the computer starts'),
        ),
        findsOneWidget,
      );
      // «Проверки подключения» на Windows пока нет — и строки нет (не серая «пока нет»).
      expect(find.byKey(const Key('open-connection-check')), findsNothing);
      // Обновления (W4): их делает служба — канал и автоматическая проверка, без «Подключать VPN после обновления».
      await tester.scrollUntilVisible(
        find.byKey(const Key('check-updates')),
        200,
      );
      expect(
        tester.widget<ListTile>(find.byKey(const Key('check-updates'))).enabled,
        isTrue,
      );
      expect(find.byKey(const Key('update_auto_check')), findsOneWidget);
      expect(find.byKey(const Key('update_reconnect_vpn')), findsNothing);
      // Локальные настройки — те же (тема), взаимоисключение и запись — по спецификации.
      await tester.scrollUntilVisible(
        find.byKey(const Key('theme_mode-dark')),
        -200,
      );
      await tester.tap(find.byKey(const Key('theme_mode-dark')));
      await tester.pumpAndSettle();
      expect(h.services.settings.value('theme_mode'), 'dark');
      // Настройки устройства — с панели; раздела «Приложения» (правила Android) и настроек службы Android на Windows нет.
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-device-settings')),
        -200,
      );
      // Строка целиком на экране: после прокрутки вверх её край может остаться под заголовком.
      await tester.ensureVisible(find.byKey(const Key('open-device-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-device-settings')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('setting-vpn_routes_on')), findsOneWidget);
      expect(find.byKey(const Key('section-apps')), findsNothing);
      expect(find.byKey(const Key('setting-vpn_apps_on')), findsNothing);
      expect(find.byKey(const Key('vpn_block_notice')), findsNothing);
      for (final key in PlatformFeatures.windows.hiddenDeviceSettings) {
        expect(find.byKey(Key('setting-$key')), findsNothing, reason: key);
      }
    },
  );

  testWidgets(
    'windows support: the service log from the pipe goes into the log sent to support',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/11/diagnostics',
          201,
          fixture('diagnostics_saved'),
        );
      final svc = FakeWindowsService(p.client());
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-support')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('send-log')));
      await tester.pumpAndSettle();
      expect(svc.callsOf(windowsUserA), contains('log.read'));
      final log =
          p.lastBody('POST /v1/devices/11/diagnostics')['log']! as String;
      expect(
        log,
        contains('device owner: none (no device passed to the service yet)'),
      );
      expect(
        log,
        contains('switch log: the windows vpn service keeps none yet'),
      );
      expect(log, isNot(contains('devtok11')));
    },
  );

  testWidgets(
    'windows home: places from the panel, protocol under the button',
    (tester) async {
      final p = FakePanel();
      final h = await windowsHarness(
        panel: p,
        service: FakeWindowsService(p.client()),
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'ru'},
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(find.text('⚡ Авто — самый быстрый'), findsOneWidget);
      expect(find.byKey(const Key('protocol-label')), findsOneWidget);
      await tester.tap(find.byKey(const Key('open-places')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('country-DE')), findsOneWidget);
      expect(find.text('🇩🇪 Германия'), findsOneWidget);
    },
  );
}
