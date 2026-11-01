// Вход через бота без доступа к панели (account/bootstrap.dart; VPN-system POST /v1/bot/app-bootstrap): ни один адрес
// API не отвечает → «Войти через Telegram-бота» → ссылка t.me с открытым ключом → код от бота из буфера обмена при
// возврате в приложение → сессия, устройство и стартовая лента у службы → главный экран с «Подключить и повторить».
import 'dart:convert';
import 'dart:io' show gzip;

import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/account/bootstrap.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/log.dart';

import 'harness.dart';

/// Упаковка, как её собирает панель (internal/appbootstrap.Seal): одноразовый ключ «сервера», HKDF, AES-256-GCM.
Future<String> seal(List<int> appPub, Map<String, Object?> payload) async {
  final x = X25519();
  final eph = await x.newKeyPair();
  final ephPub = (await eph.extractPublicKey()).bytes;
  final shared = await x.sharedSecretKey(
    keyPair: eph,
    remotePublicKey: SimplePublicKey(appPub, type: KeyPairType.x25519),
  );
  final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
    secretKey: shared,
    nonce: [...ephPub, ...appPub],
    info: utf8.encode(bootstrapInfo),
  );
  final box = await AesGcm.with256bits().encrypt(
    gzip.encode(utf8.encode(jsonEncode(payload))),
    secretKey: key,
    aad: utf8.encode(bootstrapInfo),
  );
  return bootstrapPrefix +
      base64Url
          .encode([
            ...ephPub,
            ...box.nonce,
            ...box.cipherText,
            ...box.mac.bytes,
          ])
          .replaceAll('=', '');
}

Map<String, Object?> payload(DateTime now) => {
  'v': 1,
  'created_at': now.toUtc().toIso8601String(),
  'expires_at': now.add(const Duration(minutes: 10)).toUtc().toIso8601String(),
  'user_id': 7,
  'session': {
    'token': 'boot-session',
    'first_use_by': now
        .add(const Duration(minutes: 10))
        .toUtc()
        .toIso8601String(),
  },
  'device': {
    'id': 11,
    'name': 'Android',
    'config_url': 'https://sub.example.net/sub/devtok11?format=native-v1',
  },
  'feed': jsonDecode(contract('native-v1-app-trojan-pinned')),
  'feed_nodes': 2,
  'feed_nodes_total': 3,
  'feed_endpoints': 7,
  'api_endpoints': ['https://app.example.net', 'https://r1.example.org'],
  'sub_endpoints': ['https://sub.example.net'],
};

/// Буфер обмена-заглушка (Clipboard.getData через канал платформы).
void clipboard(WidgetTester tester, String? Function() text) {
  tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
    SystemChannels.platform,
    (call) async => call.method == 'Clipboard.getData' && text() != null
        ? <String, Object?>{'text': text()}
        : null,
  );
}

/// Уход в Telegram и возврат: состояния жизненного цикла по порядку, как у Android.
void awayAndBack(WidgetTester tester) {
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

void main() {
  testWidgets(
    'no API address answers: the bot code from the clipboard signs in with the start feed',
    (tester) async {
      final log = AppLog();
      // Заблокированы и основной адрес, и резервный из кода: остаётся VPN по стартовой ленте.
      final p = FakePanel()..down.addAll(['app.example.net', 'r1.example.org']);
      final keys = MemoryBootstrapKeyStore();
      final h = await harness(panel: p, log: log, bootstrapKeys: keys);
      final s = h.services;
      expect(s.api.endpoints.allFailed, isTrue);
      await tester.pumpWidget(TayraApp(services: s));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('bootstrap-hint')), findsOneWidget);

      await tester.tap(find.byKey(const Key('bot-bootstrap')));
      await tester.pumpAndSettle();
      final link = h.platform.external.single;
      expect(link.host, 't.me');
      expect(link.path, '/tayravpnbot');
      final start = link.queryParameters['start']!;
      expect(start, startsWith('app_'));
      expect(find.byKey(const Key('bootstrap-waiting')), findsOneWidget);
      final appPub = base64Url.decode(base64Url.normalize(start.substring(4)));
      // Закрытый ключ — в хранилище, открытый — только в ссылке.
      expect(keys.key, isNotNull);

      // Возврат в приложение без кода в буфере — ни входа, ни ошибки на экране.
      String? copied = 'hello';
      clipboard(tester, () => copied);
      awayAndBack(tester);
      await tester.pumpAndSettle();
      expect(s.sessionToken, isNull);
      expect(find.byKey(const Key('bootstrap-waiting')), findsOneWidget);

      // Код скопирован в Telegram — при возврате он вставляется сам.
      final pkg = await tester.runAsync(
        () => seal(appPub, payload(DateTime.now())),
      );
      copied = 'Code:\n${pkg!}';
      awayAndBack(tester);
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      await tester.pumpAndSettle();

      expect(s.sessionToken, 'boot-session');
      expect(await s.tokens.read(), 'boot-session');
      expect(s.account.device!.id, 11);
      expect(h.bridge.source!.configUrl, contains('/sub/devtok11'));
      expect(h.bridge.handed, hasLength(1));
      expect(s.account.feed!.nodes, isNotEmpty);
      expect(s.api.endpoints.received.map((u) => u.host), [
        'app.example.net',
        'r1.example.org',
      ]);
      expect(keys.key, isNull, reason: 'the key is used once');
      // Главный экран: VPN по стартовой ленте и API через туннель — действием пользователя.
      expect(find.byKey(const Key('api-rescue')), findsOneWidget);
      h.bridge.connects = true;
      await tester.tap(find.text('Connect and retry'));
      await tester.pumpAndSettle();
      expect(h.bridge.feedAtConnect, isNotNull);
      final journal = log.entries.map((e) => e.message).join('\n');
      expect(journal, contains('signed in by the bot package'));
      expect(journal, isNot(contains('boot-session')));
      expect(journal, isNot(contains(pkg.substring(0, 40))));
    },
  );

  testWidgets(
    'a code for another sign-in and an empty clipboard are refused with texts',
    (tester) async {
      final p = FakePanel()..down.add('app.example.net');
      final h = await harness(panel: p);
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('bot-bootstrap')));
      await tester.pumpAndSettle();

      String? copied;
      clipboard(tester, () => copied);
      await tester.tap(find.byKey(const Key('bootstrap-paste')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('There is no code in the clipboard'),
        findsOneWidget,
      );

      // Код для чужого ключа (другой телефон или прежний вход).
      final other = await tester.runAsync(() async {
        final kp = await X25519().newKeyPair();
        return seal(
          (await kp.extractPublicKey()).bytes,
          payload(DateTime.now()),
        );
      });
      await tester.enterText(find.byKey(const Key('bootstrap-code')), other!);
      await tester.tap(find.byKey(const Key('bootstrap-submit')));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      await tester.pumpAndSettle();
      expect(
        find.textContaining('This code was made for another sign-in'),
        findsOneWidget,
      );
      expect(h.services.sessionToken, isNull);

      // Отмена — ключ удаляется, экран входа прежний.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('bot-bootstrap')), findsOneWidget);
    },
  );
}
