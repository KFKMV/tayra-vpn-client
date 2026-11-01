// «Проверка подключения» (connection_check.dart, connection_check_screen.dart; docs/07, «Проверка подключения»): итоги
// по ответам панели и Cloudflare на заглушках, запросы к панели — без пути мимо VPN, адреса — не в журнале; экран —
// без VPN не запускается, адрес ноды не показывает, свой адрес пользователя показывает.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/check/connection_check.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/screens/connection_check_screen.dart';
import 'package:tayra_vpn/src/vpn/vpn_api.g.dart';

import 'harness.dart';

const _nodeIp = '198.51.100.2';
const _nodeIp6 = '2001:db8:1::7';
const _userIp = '203.0.113.7';

http.Response _json(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json'},
);

/// Панель: [node] — адрес запроса наш (Хельсинки); [sameNode] — адреса Cloudflare той же ноды; [resolvers] — ответ
/// GET /v1/check/dns; [dnsOff] — зона не настроена. [direct] — запросы мимо VPN (их быть не должно).
TayraApi _api({
  bool node = true,
  Set<String> sameNode = const {_nodeIp, _nodeIp6},
  List<Map<String, Object?>> resolvers = const [],
  bool dnsOff = false,
  List<String>? direct,
}) {
  Future<http.Response> panel(http.Request r) async {
    switch ('${r.method} ${r.url.path}') {
      case 'POST /v1/check/ip':
        final seen = (jsonDecode(r.body) as Map)['seen'] as List;
        return _json({
          'ip': node ? _nodeIp : _userIp,
          'family': 4,
          'country': node ? 'FI' : 'RU',
          'node': node
              ? {
                  'country': 'FI',
                  'city': 'Helsinki',
                  'city_local': {'ru': 'Хельсинки'},
                }
              : null,
          'seen': [
            for (final s in seen)
              {
                'ip': s,
                'family': s.toString().contains(':') ? 6 : 4,
                'same_node': node && sameNode.contains(s),
              },
          ],
        });
      case 'POST /v1/check/dns':
        return dnsOff
            ? apiError(409, 'dns_check_off')
            : _json({
                'name': 'abcdefghijklmnopqrstuvwxyz.check.example.net',
                'expires_at': '2026-10-27T12:05:00Z',
              });
      case 'GET /v1/check/dns/abcdefghijklmnopqrstuvwxyz':
        expect(r.url.queryParameters['expect'], '1.1.1.1');
        return _json({'resolvers': resolvers});
    }
    return apiError(404, 'http_404');
  }

  return TayraApi(
    endpoints: EndpointPool.single(Uri.parse('https://app.example.net')),
    userAgent: 'TayraAndroid/0.1.0 (1)',
    httpClient: MockClient(panel),
    timeout: const Duration(seconds: 5),
    sessionToken: () => 't',
    direct: DirectRoute(
      client: MockClient((r) async {
        direct?.add(r.url.path);
        return http.Response('', 500);
      }),
      active: () => true,
    ),
  );
}

/// Cloudflare: [v4], [v6], [speedHost] — адрес, который видит trace (null — не отвечает); [speedOk] — замер отвечает.
http.Client _cloudflare({
  String? v4 = _nodeIp,
  String? v6,
  String? speedHost = _nodeIp,
  bool speedOk = true,
}) => MockClient.streaming((req, body) async {
  await body.drain<void>();
  final u = req.url;
  String? trace(String? ip) =>
      ip == null ? null : 'fl=1\nh=x\nip=$ip\nts=1\nloc=FI\n';
  http.StreamedResponse text(String? s) => s == null
      ? throw const SocketException('connection refused')
      : http.StreamedResponse(Stream.value(utf8.encode(s)), 200);
  if (u.path == '/cdn-cgi/trace') {
    return switch (u.host) {
      '1.1.1.1' => text(trace(v4)),
      '2606:4700:4700::1111' => text(trace(v6)),
      _ => text(trace(speedHost)),
    };
  }
  if (!speedOk) return http.StreamedResponse(const Stream.empty(), 500);
  if (u.path == '/__down') {
    final n = int.parse(u.queryParameters['bytes']!);
    if (n == 0) return http.StreamedResponse(const Stream.empty(), 200);
    // Два куска с паузой: замер видит время от первого байта.
    Stream<List<int>> chunks() async* {
      yield List.filled(500 * 1000, 0);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      yield List.filled(500 * 1000, 0);
    }

    return http.StreamedResponse(chunks(), 200);
  }
  await Future<void>.delayed(const Duration(milliseconds: 5));
  return http.StreamedResponse(const Stream.empty(), 200);
});

ConnectionChecker _checker({
  required TayraApi api,
  required http.Client cloudflare,
  required AppLog log,
  String privateDns = 'none',
  String? privateHost,
  bool resolves = true,
  LanProbe? lan,
  List<String> installed = const [],
  List<(List<int>, int)>? lanCalls,
}) => ConnectionChecker(
  api: api,
  external: cloudflare,
  privateDns: () async =>
      PrivateDnsStatus(mode: privateDns, serverName: privateHost),
  lanProbe: (ports, timeoutMs) async {
    lanCalls?.add((ports, timeoutMs));
    return lan ??
        (throw PlatformCommandError('lan_check_unavailable', 'no network'));
  },
  installedApps: () async => InstalledApps(
    ownPackage: 'com.tayravpn.app',
    apps: [
      for (final p in installed)
        InstalledApp(packageName: p, label: p, system: false, launcher: true),
    ],
  ),
  log: log,
  lookup: (host) async {
    expect(host, 'abcdefghijklmnopqrstuvwxyz.check.example.net');
    if (!resolves) throw const SocketException('no address');
    return [InternetAddress('192.0.2.1')];
  },
  limits: const SpeedLimits(
    seconds: 1,
    downBytes: 1000000,
    upBytes: 2000000,
    pings: 3,
  ),
  dnsWait: const Duration(milliseconds: 1),
);

VpnStatus _connected() => vpnStatus(
  VpnStateKind.connected,
  current: 'fi-1/ep1',
  variants: [
    VpnVariant(
      key: 'fi-1/ep1',
      node: 'fi-1',
      country: 'FI',
      city: 'Helsinki',
      profile: 'vless-reality',
      profileLabel: 'VLESS Reality',
      choicePlace: true,
      choiceProtocol: true,
      status: 'ok',
    ),
  ],
);

const _cf = {
  'family': 4,
  'via_node': false,
  'asn': 13335,
  'operator': 'CLOUDFLARENET',
  'country': 'US',
  'expected': true,
};

void main() {
  test('through the node: no leaks, IPv6 refused, the VPN resolver, speed via the VPN', () async {
    final log = AppLog();
    final direct = <String>[];
    final r = await _checker(
      api: _api(resolvers: [_cf], direct: direct),
      cloudflare: _cloudflare(),
      log: log,
    ).run(status: _connected(), feed: null);
    expect(r.ip.outcome, IpOutcome.node);
    expect(r.ip.status, CheckStatus.ok);
    expect(r.ip.node!.cityFor('ru'), 'Хельсинки');
    expect(r.ip.userIp, isNull);
    expect(r.ipv6.outcome, Ipv6Outcome.blocked);
    expect(r.ipv6.status, CheckStatus.ok);
    expect(r.dns.outcome, DnsOutcome.vpnResolver);
    expect(r.dns.operator, 'CLOUDFLARENET');
    expect(r.dns.status, CheckStatus.ok);
    expect(r.speed.viaVpn, isTrue);
    expect(r.speed.status, CheckStatus.ok);
    expect(r.speed.downMbps, greaterThan(0));
    expect(r.speed.upMbps, greaterThan(0));
    expect(r.speed.latencyMs, isNotNull);
    expect(direct, isEmpty);
    final text = log.entries.map((e) => e.message).join('\n');
    expect(
      text,
      contains('connection check: ip=node ipv6=blocked dns=vpnResolver'),
    );
    expect(text, contains('speed limits 1 s or 1 MB down and 2 MB up'));
    // Адресов — ни ноды, ни резолвера — в журнале нет.
    expect(text, isNot(contains(_nodeIp)));
    expect(text, isNot(contains('192.0.2.1')));
  });

  test('leaks: your address, IPv6 past the tunnel, another resolver with strict Private DNS, no speed', () async {
    final log = AppLog();
    final r = await _checker(
      api: _api(
        node: false,
        resolvers: [
          {..._cf, 'asn': 15169, 'operator': 'GOOGLE', 'expected': false},
        ],
      ),
      cloudflare: _cloudflare(
        v4: _userIp,
        v6: '2001:db8:9::1',
        speedHost: _userIp,
        speedOk: false,
      ),
      log: log,
      privateDns: 'strict',
      privateHost: 'dns.google',
    ).run(status: _connected(), feed: null);
    expect(r.ip.outcome, IpOutcome.leak);
    expect(r.ip.userIp, _userIp);
    expect(r.ip.country, 'RU');
    expect(r.ipv6.outcome, Ipv6Outcome.leak);
    expect(r.ipv6.userIp, '2001:db8:9::1');
    expect(r.dns.outcome, DnsOutcome.foreign);
    expect(r.dns.operator, 'GOOGLE');
    expect(r.dns.privateDnsHost, 'dns.google');
    expect(r.speed.status, CheckStatus.failed);
    final text = log.entries.map((e) => e.message).join('\n');
    // Свой адрес пользователя — тоже не в журнале; имя сервера «Частного DNS» — тоже.
    expect(text, isNot(contains(_userIp)));
    expect(text, isNot(contains('dns.google')));
    expect(text, contains('private_dns=strict'));
  });

  test('IPv6 through the node; Cloudflare sees another address than the panel: leak', () async {
    final r = await _checker(
      api: _api(resolvers: [_cf], sameNode: {_nodeIp6}),
      cloudflare: _cloudflare(v4: _userIp, v6: _nodeIp6),
      log: AppLog(),
    ).run(status: _connected(), feed: null);
    expect(r.ipv6.outcome, Ipv6Outcome.node);
    expect(r.ip.outcome, IpOutcome.leak);
    expect(r.ip.userIp, _userIp);
    expect(r.speed.viaVpn, isFalse);
    expect(r.speed.status, CheckStatus.warning);
  });

  test('no DNS check zone: by the settings; the name does not resolve: failed with a code', () async {
    var r = await _checker(
      api: _api(dnsOff: true),
      cloudflare: _cloudflare(),
      log: AppLog(),
    ).run(status: _connected(), feed: null);
    expect(r.dns.outcome, DnsOutcome.configOnly);
    expect(r.dns.status, CheckStatus.ok);
    r = await _checker(
      api: _api(),
      cloudflare: _cloudflare(),
      log: AppLog(),
      resolves: false,
    ).run(status: _connected(), feed: null);
    expect(r.dns.outcome, DnsOutcome.lookupFailed);
    expect(r.dns.errorCode, 'check_dns_lookup_failed');
    r = await _checker(
      api: _api(),
      cloudflare: _cloudflare(),
      log: AppLog(),
    ).run(status: _connected(), feed: null);
    expect(r.dns.outcome, DnsOutcome.noAnswer);
    expect(r.dns.errorCode, 'check_dns_no_answer');
  });

  group('local network', () {
    NativeConfig feed({
      required bool lanBypass,
      String appsMode = 'all',
      List<String> apps = const [],
      List<String> blocked = const [],
      List<String>? hidden,
    }) {
      final j = jsonDecode(contract('native-v1-app-trojan-pinned')) as Map;
      final s = j['settings'] as Map;
      s['lan_bypass'] = lanBypass;
      final a = (s['routing'] as Map)['apps'] as Map;
      a['mode'] = appsMode;
      a['list'] = apps;
      a['blocked'] = blocked;
      // null — панель старше 28.10.2026: поля hidden нет, все приложения мимо VPN исключает система.
      a.remove('hidden');
      if (hidden != null) a['hidden'] = hidden;
      return NativeConfig.fromJson(j);
    }

    LanProbe probe(String outcome) => LanProbe(
      outcome: outcome,
      network: 'wifi',
      ports: outcome == 'answered'
          ? ['80 answered']
          : ['80 closed after connect', '443 timeout'],
    );

    Future<ConnectionReport> run(
      NativeConfig? f,
      LanProbe? lan, {
      AppLog? log,
      List<String> installed = const [],
      List<(List<int>, int)>? calls,
    }) => _checker(
      api: _api(resolvers: [_cf]),
      cloudflare: _cloudflare(),
      log: log ?? AppLog(),
      lan: lan,
      installed: installed,
      lanCalls: calls,
    ).run(status: _connected(), feed: f);

    test('closed with the setting off; a panel without hidden: apps outside the VPN are counted without names', () async {
      final log = AppLog();
      final calls = <(List<int>, int)>[];
      final r = await run(
        feed(
          lanBypass: false,
          appsMode: 'only',
          apps: ['org.telegram.messenger'],
          blocked: ['com.example.blocked'],
        ),
        probe('no_answer'),
        log: log,
        installed: [
          'org.telegram.messenger',
          'com.example.blocked',
          'com.example.scanner',
          'com.android.chrome',
        ],
        calls: calls,
      );
      expect(r.lan.outcome, LanOutcome.closed);
      expect(r.lan.status, CheckStatus.ok);
      expect(r.lan.appsModeOn, isTrue);
      expect(r.lan.throughTayra, isFalse);
      expect(r.lan.excludedApps, 2);
      // Порты и срок — явные значения по умолчанию (LanLimits): 80 и 443, 2 с.
      expect(calls.single.$1, [80, 443]);
      expect(calls.single.$2, 2000);
      final text = log.entries.map((e) => e.message).join('\n');
      expect(text, contains('lan gateway ports 80, 443, 2000 ms each'));
      expect(
        text,
        contains(
          'connection check: lan=closed probe=no_answer network=wifi '
          'ports=[80 closed after connect, 443 timeout] lan_bypass=false apps_mode=only '
          'outside the vpn (panel without hidden): 2 app(s)',
        ),
      );
      expect(text, isNot(contains('com.example.scanner')));
      expect(text, isNot(contains('org.telegram')));
    });

    test('with hidden only the apps hidden by the system see the local network; direct through Tayra do not', () async {
      final log = AppLog();
      const installed = [
        'org.telegram.messenger',
        'com.example.blocked',
        'com.example.bank',
        'com.example.scanner',
        'com.android.chrome',
      ];
      // only: через VPN — Telegram; скрыт — банк (и не установленный); остальные — «напрямую через Tayra».
      var r = await run(
        feed(
          lanBypass: false,
          appsMode: 'only',
          apps: ['org.telegram.messenger'],
          blocked: ['com.example.blocked'],
          hidden: ['com.example.bank', 'com.example.gone'],
        ),
        probe('no_answer'),
        log: log,
        installed: installed,
      );
      expect(r.lan.outcome, LanOutcome.closed);
      expect(r.lan.throughTayra, isTrue);
      expect(r.lan.excludedApps, 1);
      expect(
        log.entries.map((e) => e.message).join('\n'),
        contains('apps_mode=only hidden by the system: 1 app(s)'),
      );
      // bypass: мимо VPN — сканер и банк, скрыт только банк.
      r = await run(
        feed(
          lanBypass: false,
          appsMode: 'bypass',
          apps: ['com.example.scanner', 'com.example.bank'],
          hidden: ['com.example.bank'],
        ),
        probe('no_answer'),
        installed: installed,
      );
      expect(r.lan.excludedApps, 1);
      // Скрытых нет — исключённых системой нет.
      r = await run(
        feed(
          lanBypass: false,
          appsMode: 'bypass',
          apps: ['com.example.scanner'],
          hidden: [],
        ),
        probe('no_answer'),
        installed: installed,
      );
      expect(r.lan.excludedApps, 0);
      // «Все через VPN» со скрытыми: система исключает только их (установленные), остальные — в VPN.
      r = await run(
        feed(
          lanBypass: false,
          hidden: ['com.example.bank', 'com.example.gone'],
        ),
        probe('no_answer'),
        log: log,
        installed: installed,
      );
      expect(r.lan.appsModeOn, isFalse);
      expect(r.lan.systemExcludes, isTrue);
      expect(r.lan.excludedApps, 1);
      expect(
        log.entries.map((e) => e.message).join('\n'),
        contains('apps_mode=all hidden by the system: 1 app(s)'),
      );
      // «Все через VPN» без скрытых — никого не исключает, не считается.
      r = await run(
        feed(lanBypass: false, hidden: []),
        probe('no_answer'),
        installed: installed,
      );
      expect(r.lan.systemExcludes, isFalse);
      expect(r.lan.excludedApps, isNull);
    });

    test(
      'answered with the setting off is a leak; with it on is fine',
      () async {
        var r = await run(feed(lanBypass: false), probe('answered'));
        expect(r.lan.outcome, LanOutcome.openError);
        expect(r.lan.status, CheckStatus.leak);
        expect(r.lan.appsModeOn, isFalse);
        expect(r.lan.excludedApps, isNull);
        r = await run(feed(lanBypass: true), probe('answered'));
        expect(r.lan.outcome, LanOutcome.open);
        expect(r.lan.status, CheckStatus.ok);
      },
    );

    test(
      'no answer with the setting on: not confirmed; bypass apps are counted',
      () async {
        final r = await run(
          feed(
            lanBypass: true,
            appsMode: 'bypass',
            apps: [
              'com.tayravpn.app',
              'com.example.scanner',
              'com.example.gone',
              'com.example.blocked',
            ],
            blocked: ['com.example.blocked'],
          ),
          probe('no_answer'),
          installed: ['com.example.scanner', 'com.example.blocked'],
        );
        expect(r.lan.outcome, LanOutcome.noAnswer);
        expect(r.lan.status, CheckStatus.warning);
        expect(r.lan.excludedApps, 1);
      },
    );

    test('no Wi-Fi, no gateway, Android failure: not checked', () async {
      var r = await run(
        feed(lanBypass: false),
        LanProbe(outcome: 'no_lan', network: 'none', ports: const []),
      );
      expect(r.lan.outcome, LanOutcome.noLan);
      expect(r.lan.status, CheckStatus.failed);
      r = await run(
        null,
        LanProbe(outcome: 'no_gateway', network: 'wifi', ports: const []),
      );
      expect(r.lan.outcome, LanOutcome.noGateway);
      expect(r.lan.appsMode, isNull);
      r = await run(null, null);
      expect(r.lan.outcome, LanOutcome.failed);
      expect(r.lan.errorCode, 'lan_check_unavailable');
      // Без ленты настройка неизвестна: не ответил — «закрыта».
      r = await run(null, probe('no_answer'));
      expect(r.lan.outcome, LanOutcome.closed);
    });
  });

  test('trace parses ip and loc; without ip it is an error', () {
    final t = TraceAnswer.parse('fl=1\nip=192.0.2.5\nloc=DE\n');
    expect(t.ip, '192.0.2.5');
    expect(t.loc, 'DE');
    expect(() => TraceAnswer.parse('loc=DE'), throwsFormatException);
  });

  for (final lang in ['en', 'ru']) {
    testWidgets(
      'screen ($lang): not without the VPN; results without the node address',
      (tester) async {
        final h = await harness(
          token: 't',
          device: deviceRecord(),
          settings: {'language': lang},
        );
        final log = AppLog();
        final report = ConnectionReport(
          ip: IpResult(
            status: CheckStatus.ok,
            outcome: IpOutcome.node,
            node: CheckNodePlace(
              country: 'FI',
              city: 'Helsinki',
              cityLocal: {'ru': 'Хельсинки'},
            ),
          ),
          ipv6: Ipv6Result(
            status: CheckStatus.ok,
            outcome: Ipv6Outcome.blocked,
          ),
          dns: DnsResult(
            status: CheckStatus.warning,
            outcome: DnsOutcome.vpnResolver,
            operator: 'CLOUDFLARENET',
            privateDnsHost: 'dns.google',
          ),
          speed: SpeedResult(
            status: CheckStatus.ok,
            downMbps: 54.4,
            upMbps: 9.37,
            latencyMs: 63,
            viaVpn: true,
          ),
          lan: LanResult(
            status: CheckStatus.ok,
            outcome: LanOutcome.closed,
            ports: const [80, 443],
            appsMode: 'only',
            lanBypass: false,
            throughTayra: true,
            excludedApps: 5,
          ),
          variant: _connected().variants.single,
        );
        await tester.pumpWidget(
          MaterialApp(
            locale: Locale(lang),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: ConnectionCheckScreen(
              services: h.services,
              checker: _FakeChecker(report, log),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final l = lookupAppLocalizations(Locale(lang));
        expect(find.text(l.checkVpnOff), findsOneWidget);
        final run = find.byKey(const Key('check-run'));
        expect(tester.widget<FilledButton>(run).onPressed, isNull);
        h.services.vpn.onStatus(_connected());
        await tester.pumpAndSettle();
        expect(find.text(l.checkVpnOff), findsNothing);
        await tester.tap(run);
        await tester.pumpAndSettle();
        expect(find.text(l.checkRetry), findsOneWidget);
        final city = lang == 'ru' ? 'Хельсинки' : 'Helsinki';
        expect(find.text(l.checkIpNode(city)), findsOneWidget);
        expect(find.text(l.checkIpv6Blocked), findsOneWidget);
        expect(find.text(l.checkDnsVpn('CLOUDFLARENET')), findsOneWidget);
        expect(
          find.text(l.checkPrivateDnsStrict('dns.google')),
          findsOneWidget,
        );
        expect(find.text(l.checkPrivateDnsAdvice), findsOneWidget);
        await tester.scrollUntilVisible(
          find.byKey(const Key('check-speed')),
          200,
        );
        expect(find.text(l.checkSpeedDown('54')), findsOneWidget);
        expect(find.text(l.checkSpeedUp('9.4')), findsOneWidget);
        expect(find.text(l.checkSpeedLatency('63')), findsOneWidget);
        await tester.scrollUntilVisible(
          find.byKey(const Key('check-lan')),
          200,
        );
        expect(find.text(l.checkLanClosed), findsOneWidget);
        expect(find.text(l.checkLanHiddenNote), findsOneWidget);
        expect(find.text(l.checkLanHiddenApps(5)), findsOneWidget);
        expect(find.text(l.checkLanOutsideNote), findsNothing);
        expect(find.textContaining(_nodeIp), findsNothing);
      },
    );
  }

  testWidgets(
    'settings open the connection check; without the VPN it explains why it does not run',
    (tester) async {
      final h = await harness(token: 't', device: deviceRecord());
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-connection-check')),
        200,
      );
      await tester.tap(find.byKey(const Key('open-connection-check')));
      await tester.pumpAndSettle();
      expect(find.text('Connection check'), findsOneWidget);
      expect(find.textContaining('The VPN is not connected'), findsOneWidget);
      expect(
        find.textContaining('downloads up to 25 MB and uploads up to 10 MB'),
        findsOneWidget,
      );
    },
  );

  testWidgets('screen: a leak shows your own address and the advice', (
    tester,
  ) async {
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      settings: {'language': 'ru'},
    );
    h.services.vpn.onStatus(_connected());
    final report = ConnectionReport(
      ip: IpResult(
        status: CheckStatus.leak,
        outcome: IpOutcome.leak,
        userIp: _userIp,
      ),
      ipv6: Ipv6Result(
        status: CheckStatus.leak,
        outcome: Ipv6Outcome.leak,
        userIp: '2001:db8:9::1',
      ),
      dns: DnsResult(
        status: CheckStatus.failed,
        outcome: DnsOutcome.noAnswer,
        errorCode: 'check_dns_no_answer',
      ),
      speed: SpeedResult(status: CheckStatus.failed, viaVpn: false),
      lan: LanResult(
        status: CheckStatus.leak,
        outcome: LanOutcome.openError,
        ports: const [80, 443],
        appsMode: 'all',
      ),
      variant: null,
    );
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('ru'),
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: ConnectionCheckScreen(
          services: h.services,
          checker: _FakeChecker(report, AppLog()),
        ),
      ),
    );
    await tester.tap(find.byKey(const Key('check-run')));
    await tester.pumpAndSettle();
    final l = lookupAppLocalizations(const Locale('ru'));
    expect(
      find.text('Сайты видят Ваш адрес $_userIp — утечка!'),
      findsOneWidget,
    );
    expect(find.text(l.checkIpLeakAdvice), findsOneWidget);
    expect(find.text(l.checkIpv6Leak('2001:db8:9::1')), findsOneWidget);
    expect(
      find.text(l.errorWithCode(l.checkDnsNoAnswer, 'check_dns_no_answer')),
      findsOneWidget,
    );
    await tester.scrollUntilVisible(find.byKey(const Key('check-speed')), 200);
    expect(
      find.text(l.errorWithCode(l.checkSpeedFailed, 'check_speed_failed')),
      findsOneWidget,
    );
    await tester.scrollUntilVisible(find.byKey(const Key('check-lan')), 200);
    expect(find.text(l.checkLanOpenError), findsOneWidget);
    // Режима приложений нет — все приложения в TUN: локальная сеть по настройке закрыта для всех, числа нет.
    expect(find.text(l.checkLanAllClosed), findsOneWidget);
    expect(find.text(l.checkLanHiddenNote), findsNothing);
    expect(find.textContaining('Сейчас VPN скрыт'), findsNothing);
  });
}

class _FakeChecker extends ConnectionChecker {
  _FakeChecker(this.report, AppLog log)
    : super(
        api: TayraApi(
          endpoints: EndpointPool.single(Uri.parse('https://app.example.net')),
          userAgent: 'TayraAndroid/0.1.0 (1)',
          httpClient: MockClient((_) async => http.Response('', 500)),
          timeout: const Duration(seconds: 1),
        ),
        external: MockClient((_) async => http.Response('', 500)),
        privateDns: () async => PrivateDnsStatus(mode: 'none'),
        lanProbe: (_, _) async =>
            LanProbe(outcome: 'no_lan', network: 'none', ports: const []),
        installedApps: () async =>
            InstalledApps(ownPackage: 'com.tayravpn.app', apps: const []),
        log: log,
      );

  final ConnectionReport report;

  @override
  Future<ConnectionReport> run({
    required VpnStatus status,
    required NativeConfig? feed,
  }) async => report;
}
