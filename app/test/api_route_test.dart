// Резервные адреса API и VPN по сохранённой ленте, когда ни один адрес не отвечает (docs/07, «Резервные адреса»).
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

final primary = Uri.parse('https://app.example.net');
final reserve = Uri.parse('https://r1.example.org');

EndpointPool apiPool(AppLog log, MemoryEndpointStore store) => EndpointPool(
  kind: EndpointKind.api,
  builtIn: [primary, reserve],
  primaryRetry: const Duration(minutes: 10),
  store: store,
  log: (m, {warn = false}) => warn ? log.warn(m) : log.info(m),
);

/// Лента, сохранённая службой :vpn (в процессе службы; здесь — у службы-заглушки).
Uint8List savedFeed() =>
    Uint8List.fromList(utf8.encode(contract('native-v1-app-trojan-pinned')));

void main() {
  test('primary is down: the build reserve answers, the note is on, the feed comes from the received sub address', () async {
    final log = AppLog();
    final store = MemoryEndpointStore();
    final p = FakePanel()..down.add(primary.host);
    final sub = EndpointPool(
      kind: EndpointKind.sub,
      builtIn: const [],
      primaryRetry: const Duration(minutes: 10),
      log: (m, {warn = false}) => log.info(m),
    );
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      panel: p,
      endpoints: apiPool(log, store),
      subEndpoints: sub,
      log: log,
    );
    final s = h.services;
    // GET /v1/config ответил с резервного адреса сборки; его списки сохранены.
    expect(s.account.config, isNotNull);
    expect(s.route.usingReserve, isTrue);
    expect(store.state!.received.map((u) => u.toString()), [
      'https://app.example.net',
      'https://api.backup.example.org',
    ]);
    expect(store.state!.preferred, reserve);
    expect(sub.received.single.host, 'sub.example.net');
    // Адресов в журнале нет — только номера.
    expect(
      log.entries.map((e) => e.message).join('\n'),
      isNot(contains('r1.example.org')),
    );

    await s.account.refreshFeed();
    expect(s.account.feed, isNotNull);
    expect(p.requests('GET /sub/devtok11').last.url.host, 'sub.example.net');
  });

  test('the feed saved by the vpn service is shown at start; signing out clears it in the service', () async {
    final p = FakePanel()..down.add(primary.host);
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      panel: p,
      endpoints: EndpointPool.single(primary),
      savedFeed: savedFeed(),
    );
    final a = h.services.account;
    expect(a.feedBody, savedFeed());
    expect(a.feed!.nodes, isNotEmpty);
    // Источник ленты передан службе: адрес ленты устройства и параметры клиента API.
    expect(h.bridge.source!.deviceId, 11);
    expect(h.bridge.source!.configUrl, deviceRecord().configUrl.toString());
    expect(h.bridge.source!.timeoutSeconds, 5);

    await a.clear();
    expect(h.bridge.calls, contains('clear-source'));
    expect(a.feedBody, isNull);
  });

  test('all addresses down, saved feed: connect the vpn on request, retry through the tunnel, keep new addresses', () async {
    final log = AppLog();
    final store = MemoryEndpointStore();
    final p = FakePanel();
    VpnController? vpn;
    // Снаружи панель не отвечает ни по одному адресу; через туннель — отвечает.
    p.reachable = (_) => vpn?.value.state == VpnStateKind.connected;
    final pool = apiPool(log, store);
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      panel: p,
      endpoints: pool,
      savedFeed: savedFeed(),
      log: log,
    );
    vpn = h.services.vpn;
    final route = h.services.route;
    expect(h.services.account.config, isNull);
    expect(pool.allFailed, isTrue);
    expect(route.offered, isTrue);
    // Само приложение VPN не включает.
    expect(h.bridge.calls, isEmpty);

    h.bridge.connects = true;
    await route.connectAndRetry();
    for (var i = 0; i < 20 && h.services.account.me == null; i++) {
      await Future<void>.delayed(Duration.zero);
    }
    // После подключения — лента заново (она ждёт ключа AmneziaWG: ключ отправлен через туннель).
    expect(h.bridge.calls.take(2), ['permission', 'connect']);
    expect(h.bridge.feedAtConnect, savedFeed());
    expect(route.viaTunnel, isTrue);
    expect(route.offered, isFalse);
    expect(pool.allFailed, isFalse);
    expect(h.services.account.config, isNotNull);
    expect(h.services.account.me, isNotNull);
    // Новый резервный домен из /v1/config сохранён: он будет в списке и после перезапуска.
    expect(
      store.state!.received.map((u) => u.host),
      contains('api.backup.example.org'),
    );
    final messages = log.entries.map((e) => e.message).toList();
    expect(
      messages,
      contains(
        contains('connecting the vpn with the saved feed (user action)'),
      ),
    );
    expect(messages, contains(contains('retrying the api through the tunnel')));
  });

  testWidgets('home screen offers Connect and retry, then shows the VPN note', (
    tester,
  ) async {
    final p = FakePanel();
    VpnController? vpn;
    p.reachable = (_) => vpn?.value.state == VpnStateKind.connected;
    final log = AppLog();
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      panel: p,
      endpoints: apiPool(log, MemoryEndpointStore()),
      savedFeed: savedFeed(),
      log: log,
    );
    vpn = h.services.vpn;
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('api-rescue')), findsOneWidget);
    expect(find.byKey(const Key('api-route-note')), findsNothing);

    h.bridge.connects = true;
    await tester.tap(find.text('Connect and retry'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('api-rescue')), findsNothing);
    expect(
      find.textContaining('The service is reached through the VPN'),
      findsOneWidget,
    );
  });

  testWidgets(
    'sign-in on a reserve address: Telegram and payment open at the main address',
    (tester) async {
      final p = FakePanel()..down.add(primary.host);
      final h = await harness(
        panel: p,
        endpoints: apiPool(AppLog(), MemoryEndpointStore()),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Using a backup service address.'),
        findsOneWidget,
      );
      expect(
        find.textContaining('open in the browser at the main address'),
        findsOneWidget,
      );
      // Мост Telegram — на кабинете (cabinet_url), а не на резервном адресе API.
      await tester.tap(find.byKey(const Key('telegram')));
      await tester.pumpAndSettle();
      expect(h.platform.opened.single.host, 'app.example.net');
    },
  );
}
