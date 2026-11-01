import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:test/test.dart';

/// Образец ответа из test/fixtures (по схемам OpenAPI VPN-system).
String fixture(String name) =>
    File('test/fixtures/$name.json').readAsStringSync();

http.Response reply(
  int status,
  String body, {
  Map<String, String> headers = const {},
}) => http.Response.bytes(
  utf8.encode(body),
  status,
  headers: {'content-type': 'application/json', ...headers},
);

/// Заглушка панели: «МЕТОД путь» → ответ; запросы — в [seen].
class FakePanel {
  final routes = <String, http.Response Function(http.Request req)>{};
  final seen = <http.Request>[];

  void on(
    String route,
    int status,
    String body, {
    Map<String, String> headers = const {},
  }) => routes[route] = (_) => reply(status, body, headers: headers);

  TayraApi api({String? token, void Function(ClientUpdate)? onUpdate}) =>
      TayraApi(
        endpoints: EndpointPool.single(Uri.parse('https://app.example.net')),
        userAgent: 'TayraAndroid/0.1.0 (1)',
        httpClient: MockClient((req) async {
          seen.add(req);
          final f = routes['${req.method} ${req.url.path}'];
          return f == null ? http.Response('not found', 404) : f(req);
        }),
        timeout: const Duration(seconds: 5),
        sessionToken: () => token,
        onClientUpdate: onUpdate,
      );

  Map<String, Object?> body(int i) =>
      jsonDecode(seen[i].body) as Map<String, Object?>;
}

Matcher apiError(String code) =>
    throwsA(isA<ApiException>().having((e) => e.code, 'code', code));

void main() {
  test(
    'client config: sign-in methods, minimums, support, cabinet, endpoints',
    () async {
      final p = FakePanel()..on('GET /v1/config', 200, fixture('config'));
      final c = await p.api().config();
      expect(c.telegram.available, isTrue);
      expect(c.telegram.botId, 7000001);
      expect(c.minClientVersions, {'android': 1});
      expect(c.supportContact!.url.host, 't.me');
      expect(c.cabinetUrl, Uri.parse('https://app.example.net'));
      expect(c.apiEndpoints, hasLength(2));
      expect(c.google!.available, isTrue);
    },
  );

  test('google: start, finish, link, unlink and the profile', () async {
    final p = FakePanel()
      ..on(
        'POST /v1/auth/google/start',
        200,
        '{"url": "https://accounts.google.com/o/oauth2/v2/auth?state=s", "expires_at": "2026-10-28T10:10:00Z"}',
      )
      ..on(
        'POST /v1/auth/google/finish',
        200,
        '{"token": "g1", "user_id": 7, "expires_at": "2027-04-28T10:00:00Z"}',
      )
      ..on(
        'POST /v1/me/google/link',
        200,
        '{"url": "https://accounts.google.com/x", "expires_at": "2026-10-28T10:10:00Z"}',
      )
      ..on(
        'POST /v1/me/google',
        200,
        '{"outcome": "already_linked", "email": "a@gmail.com"}',
      )
      ..on('DELETE /v1/me/google', 204, '')
      ..on(
        'GET /v1/me',
        200,
        fixture(
          'me',
        ).replaceFirst('"google": null', '"google": {"email": "a@gmail.com"}'),
      );
    final a = p.api(token: 't');
    final st = await a.googleStart(challenge: 'c' * 43, state: 's' * 20);
    expect(st.url.host, 'accounts.google.com');
    expect(st.toString(), isNot(contains('state')));
    expect(p.body(0), {
      'client': 'app',
      'code_challenge': 'c' * 43,
      'state': 's' * 20,
    });
    await a.googleStart(
      challenge: 'c' * 43,
      state: 's' * 20,
      redirectUri: Uri.parse('http://127.0.0.1:50123/tayra-sign-in'),
    );
    expect(p.body(1)['redirect_uri'], 'http://127.0.0.1:50123/tayra-sign-in');
    p.seen.removeAt(1);
    final r = await a.googleFinish(result: 'r1', verifier: 'v1');
    expect((r as SignedIn).session.token, 'g1');
    expect(p.body(1), {
      'result': 'r1',
      'code_verifier': 'v1',
      'session': 'app',
    });
    await a.googleLinkStart(challenge: 'c' * 43, state: 's' * 20);
    expect(p.body(2)['client'], 'app');
    final l = await a.googleLink(result: 'r2', verifier: 'v2');
    expect(l.alreadyLinked, isTrue);
    expect(l.email, 'a@gmail.com');
    expect(p.body(3), {'result': 'r2', 'code_verifier': 'v2'});
    await a.googleUnlink();
    final me = await a.me();
    expect(me.googleLinked, isTrue);
    expect(me.googleEmail, 'a@gmail.com');
  });

  test(
    'telegram sign-in of the desktop app: loopback start and finish',
    () async {
      final p = FakePanel()
        ..on(
          'POST /v1/auth/telegram/app/start',
          200,
          '{"attempt": "att", "url": "https://my.example.net/login/telegram-app?attempt=att", "expires_at": "2026-11-01T12:10:00Z"}',
        )
        ..on(
          'POST /v1/auth/telegram/app/finish',
          200,
          '{"token": "t1", "user_id": 7, "expires_at": "2027-04-28T10:00:00Z"}',
        );
      final a = p.api();
      final st = await a.telegramAppStart(
        challenge: 'c' * 43,
        state: 's' * 20,
        redirectUri: Uri.parse('http://127.0.0.1:50123/tayra-sign-in'),
      );
      expect(st.url.path, '/login/telegram-app');
      expect(st.toString(), isNot(contains('att')));
      expect(p.body(0), {
        'code_challenge': 'c' * 43,
        'state': 's' * 20,
        'redirect_uri': 'http://127.0.0.1:50123/tayra-sign-in',
      });
      final r = await a.telegramAppFinish(code: 'k1', verifier: 'v1');
      expect((r as SignedIn).session.token, 't1');
      expect(p.body(1), {
        'code': 'k1',
        'code_verifier': 'v1',
        'session': 'app',
      });
    },
  );

  test('google: older panel without sign_in.google and google', () async {
    final p = FakePanel()
      ..on(
        'GET /v1/config',
        200,
        fixture('config').replaceFirst(RegExp(r',\s*"google": \{[^}]*\}'), ''),
      )
      ..on(
        'GET /v1/me',
        200,
        fixture('me').replaceFirst('"google": null,', ''),
      );
    expect((await p.api().config()).google, isNull);
    expect((await p.api(token: 't').me()).googleLinked, isFalse);
  });

  test(
    'subscription sends Tayra-Device-Id; trial sends device_id and lang',
    () async {
      final p = FakePanel()
        ..on('GET /v1/subscription', 200, fixture('subscription_none'))
        ..on('POST /v1/trial', 201, fixture('trial_started'));
      final a = p.api(token: 'tok');
      final s = await a.subscription(deviceId: 'a1b2c3d4e5f60718');
      expect(s.status, '');
      expect(s.active, isFalse);
      expect(s.trial.available, isTrue);
      expect(p.seen[0].headers['Tayra-Device-Id'], 'a1b2c3d4e5f60718');
      final t = await a.startTrial(deviceId: 'a1b2c3d4e5f60718', lang: 'ru');
      expect(t.expiresAt, DateTime.utc(2026, 10, 27, 10));
      expect(p.seen[1].url.queryParameters['lang'], 'ru');
      expect(p.body(1), {'device_id': 'a1b2c3d4e5f60718'});
      expect(p.seen[1].headers['Authorization'], 'Bearer tok');
    },
  );

  test(
    'trial_network_limit keeps retry_at, Retry-After and the code',
    () async {
      final p = FakePanel()
        ..on(
          'POST /v1/trial',
          429,
          fixture('error_trial_network_limit'),
          headers: {'retry-after': '3600'},
        );
      final e = await p
          .api(token: 't')
          .startTrial(lang: 'en')
          .then<ApiException?>(
            (_) => null,
            onError: (Object e) => e as ApiException,
          );
      expect(e!.code, 'trial_network_limit');
      expect(e.params['retry_at'], '2026-10-25T08:00:00Z');
      expect(e.retryAfter, const Duration(hours: 1));
      expect(e.status, 429);
    },
  );

  test(
    '426 client_update_required reaches onClientUpdate with download_url',
    () async {
      final updates = <ClientUpdate>[];
      final p = FakePanel()
        ..on('POST /v1/devices', 426, fixture('error_client_update_required'));
      await expectLater(
        p.api(token: 't', onUpdate: updates.add).addAppDevice('Pixel'),
        apiError('client_update_required'),
      );
      expect(updates.single.minBuild, 140);
      expect(updates.single.source, ClientUpdateSource.refused);
      expect(updates.single.downloadUrl!.host, 'dl.example.net');
    },
  );

  test('feed Tayra-Client-Update reaches onClientUpdate too', () async {
    final updates = <ClientUpdate>[];
    final feed = File('../../contract/native-v1/native-v1-inactive.json')
        .readAsStringSync();
    final p = FakePanel()
      ..routes['GET /sub/x'] = (_) =>
          reply(200, feed, headers: {'tayra-client-update': '150'});
    final r = await p
        .api(onUpdate: updates.add)
        .fetchFeed(Uri.parse('https://app.example.net/sub/x?format=native-v1'));
    expect((r as FeedUpdated).clientUpdate, 150);
    expect(updates.single.source, ClientUpdateSource.feedHeader);
  });

  test('device app: add, list, rotate token after reinstall', () async {
    final p = FakePanel()
      ..on('POST /v1/devices', 201, fixture('device_added'))
      ..on('GET /v1/devices', 200, fixture('devices'))
      ..on('POST /v1/devices/11/app-token', 200, fixture('app_token_rotated'));
    final a = p.api(token: 't');
    final d = await a.addAppDevice('Google Pixel 8');
    expect(d.deviceId, 21);
    expect(d.device.settings['protocol'], 'auto');
    expect(p.body(0), {'name': 'Google Pixel 8', 'type': 'app'});
    final list = await a.devices();
    expect(list.account.paid, isTrue);
    expect([for (final x in list.devices) x.type], ['app', 'router']);
    expect(list.devices[1].exit!.cityFor('ru'), 'Нюрнберг');
    // Протокол WireGuard — у роутера и клиента WireGuard; у приложения поля нет.
    expect(list.devices[0].wgProtocol, isNull);
    expect(list.devices[1].wgProtocol, 'amneziawg');
    expect(list.devices[0].clientPlatform, 'android');
    expect(list.devices[1].clientPlatform, isNull);
    final r = await a.rotateAppToken(11, rotateKeys: true);
    expect(r.configUrl.queryParameters['format'], 'native-v1');
    expect(p.body(2), {'rotate_keys': true});
  });

  test('rename a device: PATCH /v1/devices/{id} with the name, 204', () async {
    final p = FakePanel()
      ..on('GET /v1/devices', 200, fixture('devices'))
      ..on('PATCH /v1/devices/12', 204, '');
    final a = p.api(token: 't');
    final router = (await a.devices()).devices[1];
    await a.renameDevice(12, 'Home router');
    expect(p.body(1), {'name': 'Home router'});
    final renamed = router.copyWith(name: 'Home router');
    expect(renamed.name, 'Home router');
    expect(renamed.wgProtocol, 'amneziawg');
    expect(renamed.settings, router.settings);
  });

  test('same phone: Tayra-Device-Id on POST /v1/devices and install-mark, reused parsed; delete a device', () async {
    final p = FakePanel()
      ..on('POST /v1/devices', 200, fixture('device_reused'))
      ..on(
        'POST /v1/devices/21/install-mark',
        200,
        fixture('install_mark_reused'),
      )
      ..on(
        'POST /v1/devices/22/install-mark',
        200,
        fixture('install_mark_marked'),
      )
      ..on(
        'POST /v1/devices/23/install-mark',
        200,
        '{"device_id": 23, "result": "reused", "reused": false}',
      )
      ..on('DELETE /v1/devices/12', 204, '');
    final a = p.api(token: 't');
    final d = await a.addAppDevice('Pixel', deviceId: 'a1b2c3d4e5f60718');
    expect(d.reused, isTrue);
    expect(d.deviceId, 11);
    expect(p.seen[0].headers['Tayra-Device-Id'], 'a1b2c3d4e5f60718');
    final m = await a.markInstall(21, deviceId: 'a1b2c3d4e5f60718');
    expect(m.reused, isTrue);
    expect(m.deviceId, 11);
    expect(m.replacedDeviceId, 21);
    expect(m.device!.name, 'Pixel 8');
    expect(m.configUrl!.path, '/sub/devtok11c');
    expect(p.seen[1].headers['Tayra-Device-Id'], 'a1b2c3d4e5f60718');
    final marked = await a.markInstall(22, deviceId: 'a1b2c3d4e5f60718');
    expect(marked.result, InstallMark.markedResult);
    expect(marked.token, isNull);
    // result и reused не сходятся — ответ не принимается, а не толкуется.
    await expectLater(
      a.markInstall(23, deviceId: 'a1b2c3d4e5f60718'),
      throwsA(anything),
    );
    await a.revokeDevice(12);
    expect(p.seen.last.method, 'DELETE');
    // Без идентификатора — как прежде: заголовка нет, reused из образца 201 — false.
    p.on('POST /v1/devices', 201, fixture('device_added'));
    final fresh = await a.addAppDevice('Pixel');
    expect(fresh.reused, isFalse);
    expect(p.seen.last.headers.containsKey('Tayra-Device-Id'), isFalse);
  });

  test(
    'wireguard key of the app: only the public key and the protocol go',
    () async {
      final p = FakePanel()
        ..on('PUT /v1/devices/11/wg-key', 200, fixture('app_wg_key'))
        ..on(
          'PUT /v1/devices/12/wg-key',
          409,
          '{"error": "wg key in use", "code": "wg_key_in_use"}',
        );
      final a = p.api(token: 't');
      final k = await a.setAppWgKey(
        11,
        publicKey: 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=',
        wgProtocol: 'amneziawg',
      );
      expect(k.deviceId, 11);
      expect(k.wgProtocol, 'amneziawg');
      expect(k.gatewayChanged, isFalse);
      expect(p.body(0), {
        'public_key': 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=',
        'wg_protocol': 'amneziawg',
      });
      await expectLater(
        a.setAppWgKey(12, publicKey: 'x', wgProtocol: 'wireguard'),
        apiError('wg_key_in_use'),
      );
    },
  );

  test('servers: order kept, Place-Order header, city_local, busy, speed, paid_only', () async {
    final p = FakePanel()
      ..on(
        'GET /v1/servers',
        200,
        fixture('servers'),
        headers: {'place-order': 'rule=nearest; point=coordinates'},
      );
    final s = await p.api(token: 't').servers();
    expect([for (final c in s.countries) c.country], ['DE', 'FI', 'US']);
    expect(s.placeOrderHeader, 'rule=nearest; point=coordinates');
    final de = s.countries.first;
    expect(de.cities.first.cityFor('ru'), 'Нюрнберг');
    expect(de.cities.first.speed!.downMbps, 480);
    expect(de.cities[1].busy, isTrue);
    expect(de.cities[1].speed, isNull);
    expect(s.countries[1].cities.first.cityFor('ru'), 'Helsinki');
    expect(s.countries.last.locked, ServerCountry.lockedPaidOnly);
  });

  test('change exit: country and city or auto', () async {
    final p = FakePanel()
      ..routes['POST /v1/devices/exit'] = (req) {
        final b = jsonDecode(req.body) as Map<String, Object?>;
        return reply(
          200,
          jsonEncode({
            'changed': [
              {
                'id': 11,
                'type': 'app',
                'exit': b['country'] == null
                    ? null
                    : {'country': b['country'], 'city': b['city']},
              },
            ],
          }),
        );
      };
    final a = p.api(token: 't');
    final c = await a.changeExit([11], country: 'DE', city: 'Nuremberg');
    expect(c.single.city, 'Nuremberg');
    final auto = await a.changeExit([11]);
    expect(auto.single.country, isNull);
    expect(p.body(1), {
      'device_ids': [11],
    });
  });

  test('device settings: specs per device type and a change with switched_off and removed', () async {
    final p = FakePanel()
      ..on('GET /v1/settings', 200, fixture('setting_specs'))
      ..on('PATCH /v1/devices/11/settings', 200, fixture('settings_change'));
    final a = p.api(token: 't');
    final specs = await a.settingSpecs(lang: 'en');
    expect(p.seen[0].url.queryParameters['lang'], 'en');
    final app = specs.forType('app');
    expect(app.map((s) => s.key), isNot(contains('client_list')));
    final protocol = app.firstWhere((s) => s.key == 'protocol');
    expect(protocol.valueTitle('vless_reality'), 'VLESS Reality');
    expect(protocol.valueTitle('unknown'), 'unknown');
    final ch = await a.updateDeviceSettings(11, {'protocol': 'hysteria2'});
    expect(ch.switchedOff, ['push_updates']);
    expect(ch.removed, {
      'direct_routes': ['example.com'],
    });
    expect(ch.settings['vpn_routes'], ['example.com']);
  });

  test('account: me, settings, sessions, deletion, referral, handoff, telegram link', () async {
    final p = FakePanel()
      ..on('GET /v1/me', 200, fixture('me'))
      ..on('GET /v1/me/settings', 200, fixture('account_settings'))
      ..on('GET /v1/me/sessions', 200, fixture('sessions'))
      ..on('POST /v1/me/sessions/close-others', 200, '{"closed": 1}')
      ..on('POST /v1/me/deletion/start', 200, fixture('deletion_start_email'))
      ..on('POST /v1/me/deletion', 200, fixture('deletion_scheduled'))
      ..on('GET /v1/me/deletion', 200, '{"deletion": null}')
      ..on('GET /v1/me/referral', 200, fixture('referral'))
      ..on('POST /v1/me/handoff', 200, fixture('handoff'))
      ..on(
        'POST /v1/me/telegram/link',
        200,
        '{"url": "https://t.me/tayra_bot?start=link_abc", "expires_at": "2026-10-24T10:10:00Z"}',
      );
    final a = p.api(token: 't');
    final me = await a.me();
    expect(me.telegramLinked, isFalse);
    expect(me.diagnosticsRequest, isNull);
    final st = await a.accountSettings(lang: 'en');
    expect(st.effective['notify.via_telegram']!.reason, 'telegram_not_linked');
    final sessions = await a.sessions();
    expect(sessions.where((s) => s.current).single.kind, 'app');
    expect(await a.closeOtherSessions(), 1);
    expect(await a.deletionStatus(), isNull);
    final start = await a.startDeletion(lang: 'ru');
    expect(start.code!.to, 'a***@example.org');
    final del = await a.confirmDeletion(
      request: start.code!.request,
      code: '12345678',
    );
    expect(del.scheduled, isTrue);
    expect((await a.referral()).code, isNull);
    final h = await a.handoff(next: '/checkout?plan_id=3&from=app');
    expect(h.url.path, '/handoff');
    expect(h.toString(), isNot(contains('hc1')));
    final link = await a.telegramLink();
    expect(link.url.host, 't.me');
    final hb = jsonDecode(
      p.seen.firstWhere((r) => r.url.path == '/v1/me/handoff').body,
    );
    expect(hb, {'next': '/checkout?plan_id=3&from=app'});
  });

  test('telegram widget fields go as they are with session app', () async {
    final p = FakePanel()
      ..on(
        'POST /v1/auth/telegram/widget',
        200,
        '{"token": "s1", "user_id": 9, "expires_at": "2026-11-23T10:00:00Z"}',
      );
    final r = await p.api().telegramWidget({
      'id': 5,
      'auth_date': 1700000000,
      'hash': 'h',
    });
    expect((r as SignedIn).session.userId, 9);
    expect(p.body(0), {
      'id': 5,
      'auth_date': 1700000000,
      'hash': 'h',
      'session': 'app',
    });
  });

  test('bot login: pending, then a session', () async {
    var polls = 0;
    final p = FakePanel()
      ..on(
        'POST /v1/auth/telegram/bot-login/start',
        200,
        '{"request": "r", "url": "https://t.me/tayra_bot?start=login_x", "expires_at": "2026-10-24T10:05:00Z"}',
      )
      ..routes['POST /v1/auth/telegram/bot-login/poll'] = (_) => polls++ == 0
          ? reply(
              200,
              '{"pending": true, "expires_at": "2026-10-24T10:05:00Z"}',
            )
          : reply(200, '{"two_factor_required": true, "challenge": "c"}');
    final a = p.api();
    final s = await a.botLoginStart();
    expect(s.toString(), isNot(contains('"r"')));
    expect(await a.botLoginPoll(s.request), isA<BotLoginPending>());
    final done = await a.botLoginPoll(s.request) as BotLoginDone;
    expect((done.result as TwoFactorRequired).challenge, 'c');
  });

  test('diagnostics and block report', () async {
    final p = FakePanel()
      ..on('POST /v1/devices/11/diagnostics', 201, fixture('diagnostics_saved'))
      ..on(
        'POST /v1/devices/11/block-reports',
        201,
        '{"report_id": "8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f", "duplicate": false}',
      );
    final a = p.api(token: 't');
    final d = await a.uploadDiagnostics(
      11,
      log: 'line',
      clientVersion: '0.1.0 (1)',
    );
    expect(d.code, 'D-7K3QPA');
    final report = BlockReport(
      reportId: '8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f',
      checkedAt: DateTime.utc(2026, 10, 24, 9),
      clientVersion: '0.1.0 (1)',
      networkType: 'mobile',
      entry: ReportEntry(
        node: 'de-1',
        endpointId: 'e1',
        protocol: 'vless',
        serverName: '',
      ),
      checks: [
        for (var i = 1; i <= 6; i++)
          CheckResult(check: i, result: i == 1 ? 'ok' : 'skipped'),
      ],
      verdict: 'undetermined',
      fallback: '',
    );
    expect(report.problems(), isEmpty);
    final saved = await a.sendBlockReport(11, report);
    expect(saved.duplicate, isFalse);
    final sent = p.body(1);
    expect(sent['checked_at'], '2026-10-24T09:00:00.000Z');
    expect((sent['checks'] as List).length, 6);
  });

  test('block report with wrong checks is caught before sending', () {
    final r = BlockReport(
      reportId: 'x',
      checkedAt: DateTime.utc(2026),
      clientVersion: '0.1.0 (1)',
      networkType: 'satellite',
      entry: ReportEntry(
        node: 'n',
        endpointId: 'e',
        protocol: 'p',
        serverName: '',
      ),
      checks: [
        CheckResult(check: 1, result: 'ok'),
        CheckResult(check: 1, result: 'odd'),
      ],
      verdict: 'undetermined',
      fallback: '',
    );
    expect(r.problems(), hasLength(3));
  });

  group('app links', () {
    final cabinet = Uri.parse('https://app.example.net');

    test(
      'state is base64url of 32 chars and the bridge address carries it',
      () {
        final s = newAppState(Random(1));
        expect(appStatePattern.hasMatch(s), isTrue);
        expect(s.length, 32);
        final u = telegramBridgeUrl(cabinet, s);
        expect(
          u.toString(),
          'https://app.example.net/login/telegram-app?state=$s',
        );
        expect(() => telegramBridgeUrl(cabinet, 'short'), throwsArgumentError);
      },
    );

    test('telegram return: state and fields from the fragment', () {
      final fields = {
        'id': 5,
        'first_name': 'Анна',
        'auth_date': 1700000000,
        'hash': 'abc',
      };
      final enc = base64Url
          .encode(utf8.encode(jsonEncode(fields)))
          .replaceAll('=', '');
      final state = newAppState(Random(2));
      final r = AppReturn.parse(
        Uri.parse(
          'https://app.example.net/app-return/telegram?tg_state=$state#tgAuthResult=$enc',
        ),
        cabinet: cabinet,
      ) as TelegramReturn;
      expect(r.state, state);
      expect(r.fields, fields);
      expect(r.toString(), isNot(contains('abc')));
    });

    test('google return: result and state or the panel error code', () {
      final state = newAppState(Random(4));
      final r = AppReturn.parse(
        Uri.parse(
          'https://app.example.net/app-return/google#google_result=R1&google_state=$state',
        ),
        cabinet: cabinet,
      ) as GoogleReturn;
      expect(r.result, 'R1');
      expect(r.state, state);
      expect(r.toString(), isNot(contains('R1')));
      final e = AppReturn.parse(
        Uri.parse(
          'https://app.example.net/app-return/google#google_error=google_attempt_invalid',
        ),
        cabinet: cabinet,
      ) as GoogleReturn;
      expect(e.error, 'google_attempt_invalid');
      for (final bad in [
        'https://app.example.net/app-return/google',
        'https://app.example.net/app-return/google#google_result=R1&google_state=short',
        'https://app.example.net/app-return/google#google_error=%3Cb%3E',
      ]) {
        expect(
          () => AppReturn.parse(Uri.parse(bad), cabinet: cabinet),
          throwsFormatException,
          reason: bad,
        );
      }
    });

    test('payment return, foreign links and broken links', () {
      expect(
        (AppReturn.parse(
          Uri.parse('https://app.example.net/app-return/payment?payment=42'),
          cabinet: cabinet,
        ) as PaymentReturn).paymentId,
        42,
      );
      expect(
        AppReturn.parse(
          Uri.parse('https://evil.example.com/app-return/payment?payment=1'),
          cabinet: cabinet,
        ),
        isNull,
      );
      expect(
        AppReturn.parse(
          Uri.parse('http://app.example.net/app-return/payment'),
          cabinet: cabinet,
        ),
        isNull,
      );
      expect(
        AppReturn.parse(
          Uri.parse('https://app.example.net/devices'),
          cabinet: cabinet,
        ),
        isNull,
      );
      expect(
        () => AppReturn.parse(
          Uri.parse(
            'https://app.example.net/app-return/telegram?tg_state=short',
          ),
          cabinet: cabinet,
        ),
        throwsFormatException,
      );
      final state = newAppState(Random(3));
      expect(
        () => AppReturn.parse(
          Uri.parse(
            'https://app.example.net/app-return/telegram?tg_state=$state#tgAuthResult=bm90IGpzb24',
          ),
          cabinet: cabinet,
        ),
        throwsFormatException,
      );
      expect(
        () => decodeTelegramAuthResult(
          base64Url.encode(utf8.encode('{"id": 1}')),
        ),
        throwsFormatException,
      );
    });
  });
}
