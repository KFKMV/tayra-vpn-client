import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/account/bootstrap.dart';

/// Вектор упаковки, общий с панелью (VPN-system internal/appbootstrap/testdata/vector-v1.json, `go test -run
/// TestVector -update`): закрытый ключ приложения, текст упаковки и что в ней.
Map<String, Object?> vector() => jsonDecode(
  File('test/fixtures/bootstrap-vector-v1.json').readAsStringSync(),
) as Map<String, Object?>;

List<int> b64(String s) => base64Url.decode(base64Url.normalize(s));

void main() {
  final at = DateTime.utc(2026, 10, 26, 12, 5);

  test('the package of the panel vector opens with the app key', () async {
    final v = vector();
    final keys = BootstrapKeys(MemoryBootstrapKeyStore(), clock: () => at);
    final key = BootstrapKey(b64(v['app_private_key'] as String), at);
    // Копирование из чата добавляет пробелы и переводы строк — они не мешают.
    final text = v['package'] as String;
    final p = await keys.open(
      'Код: ${text.substring(0, 30)}\n${text.substring(30)} ',
      key,
    );
    expect(p.sessionToken, 'test-session-token');
    expect(p.userId, 42);
    expect(p.deviceId, 7);
    expect(p.deviceName, 'Android');
    expect(
      p.configUrl.toString(),
      'https://sub.example.net/sub/test-device-token?format=native-v1',
    );
    expect(p.apiEndpoints.map((u) => u.toString()), [
      'https://app.example.net',
      'https://reserve.example.org',
    ]);
    expect(p.subEndpoints.single.toString(), 'https://sub.example.net');
    expect(jsonDecode(utf8.decode(p.feed)), {
      'schema_version': 1,
      'active': true,
      'nodes': <Object?>[],
    });
    expect(p.expiresAt, DateTime.utc(2026, 10, 26, 12, 10));
    expect(p.toString(), isNot(contains('test-session-token')));
  });

  test('signed vector: the feed bytes as signed by the panel and its signature (feed_sig)', () async {
    // VPN-system internal/appbootstrap/testdata/vector-v1-signed.json (go test -run TestVectorSigned -update): лента с
    // не-ASCII и знаками, которые json экранирует, — байты должны дойти до службы Windows ровно такими, как подписаны.
    final v = jsonDecode(
      File('test/fixtures/bootstrap-vector-v1-signed.json').readAsStringSync(),
    ) as Map<String, Object?>;
    final when = DateTime.utc(2026, 11, 1, 12, 5);
    final keys = BootstrapKeys(MemoryBootstrapKeyStore(), clock: () => when);
    final p = await keys.open(
      v['package'] as String,
      BootstrapKey(b64(v['app_private_key'] as String), when),
    );
    final sig = p.feedSignature;
    expect(sig, isNotNull);
    final feed = utf8.decode(p.feed);
    expect(feed, contains(r'\u003ctest\u003e'));
    expect(feed, contains('Алматы'));
    // Подпись — ключом панели тестов (зерно tayra-start-feed-test-seed-32byt) над сообщением службы Windows
    // (core/winsvc/startfeed.go, StartFeedMessage).
    final kp = await Ed25519().newKeyPairFromSeed(
      utf8.encode('tayra-start-feed-test-seed-32byt'),
    );
    final message = [
      ...utf8.encode(
        'tayra-start-feed-v1\n${p.configUrl}\n${p.expiresAt.millisecondsSinceEpoch ~/ 1000}\n',
      ),
      ...p.feed,
    ];
    final ok = await Ed25519().verify(
      message,
      signature: Signature(b64(sig!), publicKey: await kp.extractPublicKey()),
    );
    expect(ok, isTrue);
    // Пакет без подписи (прежний вектор) — null, без ошибки.
    final old = vector();
    final plain =
        await BootstrapKeys(MemoryBootstrapKeyStore(), clock: () => at).open(
          old['package'] as String,
          BootstrapKey(b64(old['app_private_key'] as String), at),
        );
    expect(plain.feedSignature, isNull);
  });

  test('rawJsonValue: the value of a top-level key as written', () {
    const text =
        '{"a":{"x":"}\\"{"},"feed":{"n":[1,2.50,{"s":"\\u003c"}]} ,"b":3}';
    expect(rawJsonValue(text, 'feed'), '{"n":[1,2.50,{"s":"\\u003c"}]}');
    expect(rawJsonValue(text, 'b'), '3');
    expect(rawJsonValue(text, 'missing'), isNull);
    expect(rawJsonValue('[1]', 'feed'), isNull);
  });

  test('another key, a changed text, an old package and garbage are refused with codes', () async {
    final v = vector();
    final text = v['package'] as String;
    final keys = BootstrapKeys(MemoryBootstrapKeyStore(), clock: () => at);
    final own = BootstrapKey(b64(v['app_private_key'] as String), at);
    final other = BootstrapKey(List.filled(32, 9), at);
    Future<String> code(Future<void> f) async {
      try {
        await f;
        return 'ok';
      } on BootstrapError catch (e) {
        return e.code;
      }
    }

    expect(await code(keys.open(text, other)), BootstrapError.foreign);
    final changed =
        text.substring(0, text.length - 3) +
        (text.endsWith('A') ? 'B' : 'A') +
        text.substring(text.length - 2);
    expect(await code(keys.open(changed, own)), BootstrapError.foreign);
    expect(await code(keys.open('hello', own)), BootstrapError.invalid);
    expect(await code(keys.open('TAYRA1.abc', own)), BootstrapError.invalid);
    final late = BootstrapKeys(
      MemoryBootstrapKeyStore(),
      clock: () => DateTime.utc(2026, 10, 26, 12, 11),
    );
    expect(await code(late.open(text, own)), BootstrapError.expired);
  });

  test(
    'a new sign-in keeps one key for 20 minutes and links to the bot',
    () async {
      var now = at;
      final store = MemoryBootstrapKeyStore();
      final keys = BootstrapKeys(store, clock: () => now);
      Future<String> pendingCode() async {
        try {
          await keys.pending();
          return 'ok';
        } on BootstrapError catch (e) {
          return e.code;
        }
      }

      expect(await pendingCode(), BootstrapError.notStarted);
      final link = await keys.start('tayravpnbot');
      expect(link.host, 't.me');
      expect(link.path, '/tayravpnbot');
      final start = link.queryParameters['start']!;
      expect(start, startsWith('app_'));
      // Telegram: до 64 знаков A-Z, a-z, 0-9, «_» и «-».
      expect(RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(start), isTrue);
      expect(b64(start.substring(4)), hasLength(32));
      expect(await pendingCode(), 'ok');
      now = now.add(const Duration(minutes: 21));
      expect(await pendingCode(), BootstrapError.notStarted);
      expect(store.key, isNull);
    },
  );

  test('the package is found in the clipboard text', () {
    expect(BootstrapKeys.find('no code here'), isNull);
    expect(BootstrapKeys.find('Код:\nTAYRA1.ab_c\n-d'), 'TAYRA1.ab_c-d');
  });
}
