import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:test/test.dart';

TayraApi api(MockClientHandler handler, {String? token}) => TayraApi(
  endpoints: EndpointPool.single(Uri.parse('https://app.example.net')),
  userAgent: TayraApi.userAgentFor(
    platform: 'Android',
    version: '0.1.0',
    build: 1,
  ),
  httpClient: MockClient(handler),
  timeout: const Duration(seconds: 5),
  sessionToken: () => token,
);

http.Response json(
  int status,
  Object body, {
  Map<String, String> headers = const {},
}) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json; charset=utf-8', ...headers},
);

void main() {
  test('user agent format', () {
    expect(
      TayraApi.userAgentFor(platform: 'Android', version: '1.4.0', build: 140),
      'TayraAndroid/1.4.0 (140)',
    );
  });

  test('email sign-in: bearer session, then 2FA challenge', () async {
    final seen = <String>[];
    final a = api((req) async {
      seen.add('${req.method} ${req.url.path} ${req.headers['User-Agent']}');
      final body = jsonDecode(req.body) as Map<String, Object?>;
      switch (req.url.path) {
        case '/v1/auth/email/start':
          expect(body, {'email': 'a@example.org', 'lang': 'ru'});
          return json(202, {'request': 'r1'});
        case '/v1/auth/email/verify':
          expect(body['session'], 'app');
          return body['code'] == '111111'
              ? json(200, {
                  'token': 't',
                  'user_id': 7,
                  'expires_at': '2026-11-23T10:00:00Z',
                })
              : json(200, {'two_factor_required': true, 'challenge': 'c1'});
      }
      return http.Response('not found', 404);
    });
    expect(await a.emailStart('a@example.org', lang: 'ru'), 'r1');
    final ok = await a.emailVerify(
      email: 'a@example.org',
      request: 'r1',
      code: '111111',
    );
    expect((ok as SignedIn).session.userId, 7);
    final tf = await a.emailVerify(
      email: 'a@example.org',
      request: 'r1',
      code: '222222',
    );
    expect((tf as TwoFactorRequired).challenge, 'c1');
    expect(seen.first, 'POST /v1/auth/email/start TayraAndroid/0.1.0 (1)');
  });

  test('server error keeps code, text and params', () async {
    final a = api(
      (req) async => json(409, {
        'error': 'device limit reached',
        'code': 'device_limit_reached',
        'params': {'limit': 3},
      }),
      token: 'tok',
    );
    final e = await a
        .addAppDevice('Pixel 8')
        .then<ApiException?>(
          (_) => null,
          onError: (Object e) => e as ApiException,
        );
    expect(e?.code, 'device_limit_reached');
    expect(e?.params['limit'], 3);
    expect(e?.fromServer, isTrue);
  });

  test('no error body: http_<status> or http_error', () async {
    for (final (status, code) in [(502, 'http_502'), (418, 'http_error')]) {
      final a = api((req) async => http.Response('<html>proxy</html>', status));
      await expectLater(
        a.logout(),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', code)),
      );
    }
  });

  test('request did not reach the server: network', () async {
    final a = api(
      (req) async => throw http.ClientException('connection refused'),
    );
    await expectLater(
      a.logout(),
      throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
    );
  });

  test('bearer token is sent to the account API but not to the feed', () async {
    final auth = <String, String?>{};
    final feed = File(
      '../../contract/native-v1/native-v1-app-trojan-pinned.json',
    ).readAsStringSync();
    final a = api((req) async {
      auth[req.url.path] = req.headers['Authorization'];
      if (req.url.path.startsWith('/sub/')) {
        if (req.headers['If-None-Match'] == '"e1"') {
          return http.Response('', 304);
        }
        return http.Response.bytes(
          utf8.encode(feed),
          200,
          headers: {'etag': '"e1"', 'tayra-client-update': '140'},
        );
      }
      return json(201, {
        'device': {
          'id': 5,
          'name': 'Pixel 8',
          'type': 'app',
          'settings': {'protocol': 'auto'},
          'exit': null,
          'speed_limit_mbps': null,
          'over_limit': false,
          'last_seen_at': null,
          'created_at': '2026-10-24T10:00:00Z',
        },
        'token': 'devtok',
        'subscription_url': 'https://sub.example.net/sub/devtok',
        'config_url': 'https://sub.example.net/sub/devtok?format=native-v1',
      });
    }, token: 'tok');
    final d = await a.addAppDevice('Pixel 8');
    expect(d.configUrl.queryParameters['format'], 'native-v1');
    final r = await a.fetchFeed(d.configUrl) as FeedUpdated;
    expect(r.etag, '"e1"');
    expect(r.clientUpdate, 140);
    expect(r.config.nodes, hasLength(2));
    expect(utf8.decode(r.body), feed);
    expect(
      await a.fetchFeed(d.configUrl, etag: r.etag),
      isA<FeedNotModified>(),
    );
    expect(auth['/v1/devices'], 'Bearer tok');
    expect(auth['/sub/devtok'], isNull);
  });

  test('feed of the wrong shape: response_invalid', () async {
    final a = api((req) async => http.Response('{"schema_version": 2}', 200));
    await expectLater(
      a.fetchFeed(Uri.parse('https://sub.example.net/sub/x?format=native-v1')),
      throwsA(
        isA<ApiException>().having((e) => e.code, 'code', 'response_invalid'),
      ),
    );
  });

  group('direct network when the vpn path fails', () {
    final primary = Uri.parse('https://app.example.net');
    final reserve = Uri.parse('https://reserve.example.org');

    ({TayraApi api, List<String> log, List<String> direct}) setup({
      required Future<http.Response> Function(http.Request r) viaTunnel,
      required Future<http.Response> Function(http.Request r) viaDirect,
      bool active = true,
    }) {
      final log = <String>[];
      final direct = <String>[];
      final pool = EndpointPool(
        kind: EndpointKind.api,
        builtIn: [primary, reserve],
        primaryRetry: const Duration(minutes: 10),
        log: (m, {warn = false}) => log.add(m),
      );
      return (
        api: TayraApi(
          endpoints: pool,
          userAgent: 'TayraAndroid/0.1.0 (1)',
          httpClient: MockClient(viaTunnel),
          timeout: const Duration(seconds: 5),
          sessionToken: () => 'tok',
          direct: DirectRoute(
            client: MockClient((r) {
              direct.add('${r.method} ${r.url.host}${r.url.path}');
              return viaDirect(r);
            }),
            active: () => active,
          ),
        ),
        log: log,
        direct: direct,
      );
    }

    Never tls(http.Request r) => throw const HandshakeException(
      'Connection terminated during handshake',
    );

    test(
      'none answers through the vpn: the same addresses go directly',
      () async {
        final t = setup(
          viaTunnel: tls,
          viaDirect: (r) async {
            expect(r.headers['Authorization'], 'Bearer tok');
            expect(r.body, '{"lang":"ru"}');
            return http.Response('', 204);
          },
        );
        await t.api.setLanguage('ru');
        expect(t.direct, ['PATCH app.example.net/v1/me']);
        expect(t.log, contains('api: none of 2 address(es) answered'));
        expect(
          t.log,
          contains(
            'api: through the vpn none answered; trying the direct network',
          ),
        );
        expect(
          t.log,
          contains(
            'api: #1/2 (primary, build) answered on the direct network (PATCH /v1/me)',
          ),
        );
        // Адресов в журнале нет — только номера.
        expect(t.log.join('\n'), isNot(contains('example')));
        expect(t.api.endpoints.allFailed, isFalse);
        // Порядок перебора через туннель прежний: ответ мимо VPN его не меняет.
        expect(t.api.endpoints.usingReserve, isFalse);
      },
    );

    test(
      'connection check requests never go directly: a false leak would show',
      () async {
        final t = setup(
          viaTunnel: tls,
          viaDirect: (r) async => throw StateError('must not go directly'),
        );
        await expectLater(
          t.api.checkIp(['192.0.2.1']),
          throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
        );
        expect(t.direct, isEmpty);
        expect(
          t.log,
          contains(
            'api: POST /v1/check/ip is tunnel-only: not retried over the direct network',
          ),
        );
      },
    );

    test('connection check answers parse', () async {
      final t = setup(
        viaTunnel: (r) async => switch (r.url.path) {
          '/v1/check/ip' => json(200, {
            'ip': '192.0.2.1',
            'family': 4,
            'country': null,
            'node': {
              'country': 'FI',
              'city': 'Helsinki',
              'city_local': {'ru': 'Хельсинки'},
            },
            'seen': [
              {'ip': '2001:db8::1', 'family': 6, 'same_node': true},
            ],
          }),
          '/v1/check/dns' => json(200, {
            'name': 'abc.check.example.net',
            'expires_at': '2026-10-27T12:05:00Z',
          }),
          _ => json(200, {
            'resolvers': [
              {
                'family': 4,
                'via_node': false,
                'asn': 13335,
                'operator': 'CLOUDFLARENET',
                'country': 'US',
                'expected': true,
              },
            ],
          }),
        },
        viaDirect: (r) async => throw StateError('must not go directly'),
      );
      final ip = await t.api.checkIp(['2001:db8::1']);
      expect(ip.node!.cityFor('ru'), 'Хельсинки');
      expect(ip.country, isNull);
      expect(ip.seen.single.sameNode, isTrue);
      final probe = await t.api.startDnsCheck();
      expect(probe.token, 'abc');
      final res = await t.api.dnsCheck(probe.token, expect: '1.1.1.1');
      expect(res.single.expected, isTrue);
      expect(res.single.operator, 'CLOUDFLARENET');
    });

    test(
      'the direct path tries the next address and keeps server errors',
      () async {
        final t = setup(
          viaTunnel: tls,
          viaDirect: (r) async => r.url.host == 'app.example.net'
              ? throw http.ClientException(
                  'direct network: direct_unreached: ConnectException',
                )
              : json(429, {'error': 'slow down', 'code': 'rate_limited'}),
        );
        await expectLater(
          t.api.setLanguage('ru'),
          throwsA(
            isA<ApiException>().having((e) => e.code, 'code', 'rate_limited'),
          ),
        );
        expect(t.direct, [
          'PATCH app.example.net/v1/me',
          'PATCH reserve.example.org/v1/me',
        ]);
        expect(
          t.log,
          contains(
            'api: direct network: #1/2 (primary, build) did not answer (PATCH /v1/me: direct network: direct_unreached: ConnectException): trying the next address',
          ),
        );
      },
    );

    test('nothing answers directly either: the error stays network', () async {
      final t = setup(viaTunnel: tls, viaDirect: tls);
      await expectLater(
        t.api.setLanguage('ru'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
      );
      expect(t.direct, hasLength(2));
      expect(
        t.log,
        contains(
          'api: direct network: none of 2 address(es) answered either: the error stays',
        ),
      );
      expect(t.api.endpoints.allFailed, isTrue);
    });

    test('no network without the vpn: one line, no address loop', () async {
      final t = setup(
        viaTunnel: tls,
        viaDirect: (r) async => throw NoDirectNetwork(
          'direct network: direct_no_network: no network without the vpn is known',
        ),
      );
      await expectLater(
        t.api.setLanguage('ru'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
      );
      expect(t.direct, hasLength(1));
      expect(
        t.log.last,
        'api: direct network: PATCH /v1/me: direct network: direct_no_network: no network without the vpn is known: the error stays',
      );
    });

    test('the vpn is off or the path is off: no direct attempt', () async {
      final t = setup(
        viaTunnel: tls,
        viaDirect: (r) async => http.Response('', 204),
        active: false,
      );
      await expectLater(
        t.api.setLanguage('ru'),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
      );
      expect(t.direct, isEmpty);
    });

    test('a POST that timed out is not repeated directly', () async {
      final t = setup(
        viaTunnel: (r) async {
          await Future<void>.delayed(const Duration(seconds: 10));
          return http.Response('', 204);
        },
        viaDirect: (r) async => http.Response('', 204),
      );
      await expectLater(
        t.api.logout(),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
      );
      expect(t.direct, isEmpty);
    });

    test(
      'a server answer through the vpn is an answer: no direct attempt',
      () async {
        final t = setup(
          viaTunnel: (r) async =>
              json(503, {'error': 'maintenance', 'code': 'maintenance'}),
          viaDirect: (r) async => http.Response('', 204),
        );
        await expectLater(
          t.api.setLanguage('ru'),
          throwsA(
            isA<ApiException>().having((e) => e.code, 'code', 'maintenance'),
          ),
        );
        expect(t.direct, isEmpty);
      },
    );
  });
}
