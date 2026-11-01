import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/account/account_controller.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

void main() {
  test('update notice: only builds above this one, the bigger minimum and the download link stay', () {
    final log = AppLog();
    final n = UpdateNotice(log, build: 120);
    n.report(ClientUpdate(minBuild: 100, source: ClientUpdateSource.config));
    expect(n.value, isNull);
    n.report(
      ClientUpdate(
        minBuild: 130,
        source: ClientUpdateSource.refused,
        downloadUrl: Uri.parse('https://dl.example.net/a.apk'),
      ),
    );
    n.report(
      ClientUpdate(minBuild: 130, source: ClientUpdateSource.feedHeader),
    );
    expect(n.value!.downloadUrl, Uri.parse('https://dl.example.net/a.apk'));
    n.report(
      ClientUpdate(minBuild: 140, source: ClientUpdateSource.feedHeader),
    );
    expect(n.value!.minBuild, 140);
    expect(n.value!.downloadUrl, isNotNull);
    expect(log.entries.where((e) => e.level == LogLevel.warn), isNotEmpty);
  });

  test(
    'wireguard key in use by another device: a new pair and one more PUT',
    () async {
      final p = FakePanel();
      var refused = false;
      p.routes['PUT /v1/devices/11/wg-key'] = (req) {
        if (!refused) {
          refused = true;
          return apiError(409, 'wg_key_in_use');
        }
        p.wgKeys.add(jsonDecode(req.body) as Map<String, Object?>);
        return reply(200, fixture('app_wg_key'));
      };
      final h = await harness(
        token: 't',
        device: deviceRecord().withWgKey('b2xk', 'amneziawg'),
        panel: p,
      );
      final a = h.services.account;
      await a.refreshFeed();
      expect(h.bridge.calls, ['wg-key', 'wg-key rotate']);
      expect(p.wgKeys.single['public_key'], h.bridge.keys.last);
      expect(a.device!.wgPublicKey, h.bridge.keys.last);
      // Лента перечитана: у входа AmneziaWG есть пир, ключ больше не нужен.
      expect(a.feed!.nodes.first.endpoints.any((e) => e.peer != null), isTrue);
      await a.refreshFeed();
      expect(h.bridge.calls, hasLength(2));
    },
  );

  group('native-v1 feed from the vpn service', () {
    test(
      '40 nodes × 10 entries: parsed off the ui isolate, the screens get it',
      () async {
        final big = bigContract();
        expect(feedParsedInIsolate(big.length), isTrue);
        final h = await harness(
          token: 't',
          device: deviceRecord(),
          savedFeed: big,
        );
        final a = h.services.account;
        expect(a.feed!.nodes, hasLength(40));
        expect(a.feedBody, big);
        final line = h.services.log.entries
            .map((e) => e.message)
            .firstWhere(
              (m) => m.startsWith('native-v1 feed from the vpn service'),
            );
        expect(line, contains('off the ui isolate'));
        expect(line, contains('${big.length} bytes'));
      },
    );

    test('a small feed is parsed at once, before the call returns', () async {
      final h = await harness(token: 't', device: deviceRecord());
      final a = h.services.account;
      expect(a.feed, isNull);
      final body = utf8.encode(contract('native-v1-app-trojan-pinned'));
      h.services.vpn.onFeed(
        FeedState(body: body, etag: '"s"', fromCache: false, viaReserve: false),
      );
      expect(a.feed!.nodes, isNotEmpty);
      expect(
        h.services.log.entries.last.message,
        contains('on the ui isolate'),
      );
    });

    test(
      'a newer feed during the isolate parse wins: the late result is dropped',
      () async {
        final h = await harness(token: 't', device: deviceRecord());
        final a = h.services.account;
        final notified = Completer<void>();
        void onChange() {
          if (a.feed?.nodes.length == 40 && !notified.isCompleted) {
            notified.complete();
          }
        }

        a.addListener(onChange);
        final big = bigContract();
        final small = utf8.encode(contract('native-v1-app-trojan-pinned'));
        final vpn = h.services.vpn;
        vpn.onFeed(
          FeedState(
            body: big,
            etag: '"b"',
            fromCache: false,
            viaReserve: false,
          ),
        );
        // Новая лента, пока большая ещё разбирается.
        vpn.onFeed(
          FeedState(
            body: small,
            etag: '"s"',
            fromCache: false,
            viaReserve: false,
          ),
        );
        expect(a.feedBody, small);
        // Разбор в изоляте закончился и отброшен.
        await a.feedParsed;
        expect(
          h.services.log.entries.any(
            (e) => e.message.contains('dropped after parsing'),
          ),
          isTrue,
        );
        expect(a.feedBody, small);
        expect(notified.isCompleted, isFalse);
        a.removeListener(onChange);
      },
    );

    test('the same large feed twice: one parse, both wait for it', () async {
      final h = await harness(token: 't', device: deviceRecord());
      final a = h.services.account;
      final big = bigContract(nodes: 20);
      final vpn = h.services.vpn;
      final st = FeedState(
        body: big,
        etag: '"b"',
        fromCache: false,
        viaReserve: false,
      );
      vpn.onFeed(st);
      // Служба сообщает ту же ленту ещё раз (ответ на запрос): второго разбора нет.
      vpn.onFeed(
        FeedState(
          body: Uint8List.fromList(big),
          etag: '"b"',
          fromCache: false,
          viaReserve: false,
        ),
      );
      await a.feedParsed;
      expect(a.feed!.nodes, hasLength(20));
      expect(
        h.services.log.entries.where(
          (e) => e.message.startsWith('native-v1 feed from the vpn service'),
        ),
        hasLength(1),
      );
    });
  });
}
