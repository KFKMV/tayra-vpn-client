import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:test/test.dart';

final primary = Uri.parse('https://app.example.net');
final reserve = Uri.parse('https://r1.example.org');
final reserve2 = Uri.parse('https://r2.example.org');

/// Как отвечает хост: по умолчанию — 200 с телом конфигурации; [down] — отказ соединения, [tls] — сбой TLS, [hang] —
/// без ответа (тайм-аут).
class Hosts {
  final down = <String>{};
  final tls = <String>{};
  final hang = <String>{};
  final seen = <String>[];
  http.Response Function(http.Request req)? answer;

  http.Client client() => MockClient((req) async {
    seen.add('${req.method} ${req.url.host}${req.url.path}');
    final h = req.url.host;
    if (down.contains(h)) {
      throw http.ClientException('Connection refused', req.url);
    }
    if (tls.contains(h)) throw const HandshakeException('handshake failed');
    if (hang.contains(h)) await Completer<void>().future;
    return answer?.call(req) ?? http.Response(jsonEncode({'ok': true}), 200);
  });
}

class Clock {
  DateTime now = DateTime.utc(2026, 10, 25, 12);
  DateTime call() => now;
}

void main() {
  late Hosts hosts;
  late Clock clock;
  late List<String> log;
  late MemoryEndpointStore store;

  EndpointPool pool(
    List<Uri> builtIn, {
    EndpointKind kind = EndpointKind.api,
  }) => EndpointPool(
    kind: kind,
    builtIn: builtIn,
    primaryRetry: const Duration(minutes: 10),
    store: store,
    clock: clock.call,
    log: (m, {warn = false}) => log.add('${warn ? 'W' : 'I'} $m'),
  );

  TayraApi api(EndpointPool p, {EndpointPool? sub}) => TayraApi(
    endpoints: p,
    subEndpoints: sub,
    userAgent: 'TayraAndroid/0.1.0 (1)',
    httpClient: hosts.client(),
    timeout: const Duration(milliseconds: 50),
  );

  setUp(() {
    hosts = Hosts();
    clock = Clock();
    log = [];
    store = MemoryEndpointStore();
  });

  test(
    'network error, TLS — the next address; the one that answered goes first',
    () async {
      final p = pool([primary, reserve, reserve2]);
      final a = api(p);
      hosts.down.add(primary.host);
      hosts.tls.add(reserve.host);
      hosts.answer = (_) => http.Response('', 204);
      await a.logout();
      expect(hosts.seen, [
        'POST app.example.net/v1/auth/logout',
        'POST r1.example.org/v1/auth/logout',
        'POST r2.example.org/v1/auth/logout',
      ]);
      expect(p.usingReserve, isTrue);
      expect(store.state!.preferred, reserve2);
      // В журнале — номер и источник, без адреса.
      expect(log.join('\n'), isNot(contains('example')));
      expect(log, contains(startsWith('W api: using #3/3 (reserve, build)')));

      hosts.seen.clear();
      await a.logout();
      expect(hosts.seen, ['POST r2.example.org/v1/auth/logout']);
    },
  );

  test('server error code is an answer: no other address is tried', () async {
    final a = api(pool([primary, reserve]));
    hosts.answer = (_) => http.Response(
      jsonEncode({'error': 'unavailable', 'code': 'maintenance'}),
      503,
    );
    await expectLater(
      a.me(),
      throwsA(isA<ApiException>().having((e) => e.code, 'code', 'maintenance')),
    );
    hosts.answer = (_) => http.Response('not found', 404);
    await expectLater(
      a.me(),
      throwsA(isA<ApiException>().having((e) => e.code, 'code', 'http_404')),
    );
    expect(hosts.seen, [
      'GET app.example.net/v1/me',
      'GET app.example.net/v1/me',
    ]);
  });

  test('429 of the panel is an answer: no switch to a reserve, Retry-After is kept', () async {
    final p = pool([primary, reserve]);
    final a = api(p);
    hosts.answer = (_) => http.Response(
      jsonEncode({'error': 'too many requests', 'code': 'rate_limited'}),
      429,
      headers: {'retry-after': '42'},
    );
    await expectLater(
      a.me(),
      throwsA(
        isA<ApiException>()
            .having((e) => e.code, 'code', 'rate_limited')
            .having(
              (e) => e.retryAfter,
              'retryAfter',
              const Duration(seconds: 42),
            ),
      ),
    );
    expect(hosts.seen, ['GET app.example.net/v1/me']);
    expect(p.usingReserve, isFalse);
    expect(store.state?.preferred, isNull);
  });

  test('gateway 502/503/504 without a panel answer: the next address; POST is not repeated', () async {
    final p = pool([primary, reserve]);
    final a = api(p);
    hosts.answer = (req) => req.url.host == primary.host
        ? http.Response('<html>Bad gateway</html>', 502)
        : http.Response(File('test/fixtures/me.json').readAsStringSync(), 200);
    await a.me();
    expect(hosts.seen, [
      'GET app.example.net/v1/me',
      'GET r1.example.org/v1/me',
    ]);
    expect(p.usingReserve, isTrue);
    expect(log, contains(contains('gateway HTTP 502')));

    // POST: шлюз мог донести запрос до панели — на другом адресе он не повторяется.
    final q = pool([primary, reserve]);
    final b = api(q);
    hosts.seen.clear();
    hosts.answer = (_) => http.Response('', 504);
    await expectLater(
      b.logout(),
      throwsA(isA<ApiException>().having((e) => e.code, 'code', 'http_504')),
    );
    expect(hosts.seen, ['POST app.example.net/v1/auth/logout']);
  });

  test('back to the primary on the next request after primaryRetry', () async {
    final p = pool([primary, reserve]);
    final a = api(p);
    hosts.answer = (_) =>
        http.Response(File('test/fixtures/me.json').readAsStringSync(), 200);
    hosts.down.add(primary.host);
    await a.me();
    hosts.seen.clear();

    clock.now = clock.now.add(const Duration(minutes: 9));
    await a.me();
    expect(hosts.seen, ['GET r1.example.org/v1/me']);

    // 10 минут: основной первым, он всё ещё не отвечает — резервный; следующая попытка — через 10 минут после этой.
    clock.now = clock.now.add(const Duration(minutes: 1));
    hosts.seen.clear();
    await a.me();
    expect(hosts.seen, [
      'GET app.example.net/v1/me',
      'GET r1.example.org/v1/me',
    ]);
    hosts.seen.clear();
    clock.now = clock.now.add(const Duration(minutes: 5));
    await a.me();
    expect(hosts.seen, ['GET r1.example.org/v1/me']);

    // Основной ожил: через 10 минут запрос уходит на него, и он снова первый.
    hosts.down.clear();
    clock.now = clock.now.add(const Duration(minutes: 5));
    hosts.seen.clear();
    await a.me();
    await a.me();
    expect(hosts.seen, [
      'GET app.example.net/v1/me',
      'GET app.example.net/v1/me',
    ]);
    expect(p.usingReserve, isFalse);
    expect(store.state!.preferred, isNull);
    expect(
      log,
      contains('I api: back on the primary address #1/2 (primary, build)'),
    );
  });

  test(
    'ranked: the last answered first, no primary retry and no log line',
    () async {
      final p = pool([primary, reserve, reserve2]);
      expect([for (final c in p.ranked()) c.url], [primary, reserve, reserve2]);
      final a = api(p);
      hosts.answer = (_) =>
          http.Response(File('test/fixtures/me.json').readAsStringSync(), 200);
      hosts.down.add(primary.host);
      await a.me();
      expect(p.ranked().map((c) => c.label), [
        '#2/3 (reserve, build)',
        '#1/3 (primary, build)',
        '#3/3 (reserve, build)',
      ]);
      // Срок возврата на основной прошёл: ranked его не тратит — следующий запрос API всё равно пробует основной первым.
      clock.now = clock.now.add(const Duration(minutes: 10));
      final lines = log.length;
      expect(p.ranked().first.url, reserve);
      expect(log.length, lines);
      hosts.seen.clear();
      await a.me();
      expect(hosts.seen.first, 'GET app.example.net/v1/me');
    },
  );

  test('POST timeout is not repeated elsewhere; the next request starts with the next address', () async {
    final p = pool([primary, reserve]);
    final a = api(p);
    hosts.hang.add(primary.host);
    hosts.answer = (_) => http.Response(jsonEncode({'request': 'r1'}), 202);
    await expectLater(
      a.emailStart('a@example.org', lang: 'en'),
      throwsA(isA<ApiException>().having((e) => e.code, 'code', 'network')),
    );
    expect(hosts.seen, ['POST app.example.net/v1/auth/email/start']);
    expect(await a.emailStart('a@example.org', lang: 'en'), 'r1');
    expect(hosts.seen.last, 'POST r1.example.org/v1/auth/email/start');

    // GET без ответа повторяется на другом адресе.
    hosts.hang
      ..clear()
      ..add(reserve.host);
    hosts.answer = (_) =>
        http.Response(File('test/fixtures/me.json').readAsStringSync(), 200);
    hosts.seen.clear();
    await a.me();
    expect(hosts.seen, [
      'GET r1.example.org/v1/me',
      'GET app.example.net/v1/me',
    ]);
  });

  test('all addresses down: network error and allFailed; addresses from /v1/config are kept and tried first', () async {
    final p = pool([primary]);
    var changes = 0;
    p.onChanged = () => changes++;
    final a = api(p);
    hosts.down.add(primary.host);
    await expectLater(
      a.me(),
      throwsA(
        isA<ApiException>()
            .having((e) => e.code, 'code', 'network')
            .having((e) => e.message, 'message', contains('none of 1')),
      ),
    );
    expect(p.allFailed, isTrue);
    expect(changes, 1);

    p.setReceived([reserve, Uri.parse('http://plain.example.org')]);
    expect(store.state!.received, [reserve]);
    expect(
      log,
      contains(startsWith('W api: address #2 from /v1/config is not https')),
    );
    hosts.answer = (_) =>
        http.Response(File('test/fixtures/me.json').readAsStringSync(), 200);
    await a.me();
    expect(hosts.seen.last, 'GET r1.example.org/v1/me');
    expect(p.allFailed, isFalse);
    // Полученный список — основной первым: r1 — #1, зашитый в сборку — после него.
    expect(p.usingReserve, isFalse);

    // После перезапуска: полученные адреса — из хранилища.
    final again = pool([primary]);
    await again.load();
    expect(again.all().map((c) => c.url), [reserve, primary]);
  });

  test('feed: the same /sub/<token> on the next subscription base', () async {
    final sub = pool(const [], kind: EndpointKind.sub);
    sub.setReceived([
      Uri.parse('https://sub.example.net'),
      Uri.parse('https://cdn.example.org/s/'),
    ]);
    final a = api(pool([primary]), sub: sub);
    hosts.down.add('sub.example.net');
    final feed = File('../../contract/native-v1/native-v1-inactive.json')
        .readAsStringSync();
    hosts.answer = (req) => http.Response(feed, 200, headers: {'etag': '"e1"'});
    final r = await a.fetchFeed(
      Uri.parse('https://sub.example.net/sub/tok1?format=native-v1'),
    );
    expect(r, isA<FeedUpdated>());
    expect(hosts.seen, [
      'GET sub.example.net/sub/tok1',
      'GET cdn.example.org/s/sub/tok1',
    ]);
    expect(sub.usingReserve, isTrue);

    // База config_url не из полученных — последней в списке.
    hosts.seen.clear();
    hosts.down.add('cdn.example.org');
    await a.fetchFeed(
      Uri.parse('https://old.example.net/sub/tok1?format=native-v1'),
    );
    expect(hosts.seen, [
      'GET cdn.example.org/s/sub/tok1',
      'GET sub.example.net/sub/tok1',
      'GET old.example.net/sub/tok1',
    ]);
  });

  test('feed address without /sub/ is fetched as is', () {
    expect(
      TayraApi.feedPath(Uri.parse('https://x.example.net/feed/1')),
      isNull,
    );
    final (base, rest) = TayraApi.feedPath(
      Uri.parse('https://x.example.net/p/sub/t?format=native-v1'),
    )!;
    expect(base, Uri.parse('https://x.example.net/p'));
    expect(
      TayraApi.feedOn(
        Uri.parse('https://y.example.org'),
        rest,
        Uri.parse('https://x.example.net/p/sub/t?format=native-v1'),
      ),
      Uri.parse('https://y.example.org/sub/t?format=native-v1'),
    );
  });

  test('broken stored state: a line in the log and the build list', () async {
    final s = _Throwing();
    final p = EndpointPool(
      kind: EndpointKind.api,
      builtIn: [primary],
      primaryRetry: const Duration(minutes: 10),
      store: s,
      log: (m, {warn = false}) => log.add(m),
    );
    await p.load();
    expect(p.all().map((c) => c.url), [primary]);
    expect(log.single, contains('not readable'));
    expect(
      () => EndpointState.fromJson({'received': 'x'}),
      throwsFormatException,
    );
  });
}

class _Throwing implements EndpointStore {
  @override
  Future<EndpointState?> read() async => throw const FormatException('bad');

  @override
  Future<void> write(EndpointState state) async {}
}
