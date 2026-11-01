// Клиент «мимо VPN» (lib/src/platform/direct_http.dart) на заглушке моста: запрос целиком уходит в Kotlin, ответ и
// отказы — как у обычного клиента HTTP, чтобы перебор адресов TayraApi разбирал их так же.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/direct_http.dart';
import 'package:tayra_vpn/src/platform/platform_api.g.dart';

void main() {
  test(
    'the request goes whole to the bridge and the answer comes back',
    () async {
      DirectHttpRequest? sent;
      final log = AppLog();
      final c = DirectNetworkClient(
        timeout: const Duration(seconds: 7),
        log: log,
        send: (r) async {
          sent = r;
          return DirectHttpResponse(
            status: 200,
            headers: {'content-type': 'application/json'},
            body: Uint8List.fromList(utf8.encode('{"ok":true}')),
            network: 'cellular',
          );
        },
      );
      final res = await c.patch(
        Uri.parse('https://app.example.net/v1/me'),
        headers: {'Authorization': 'Bearer tok'},
        body: '{"lang":"ru"}',
      );
      expect(res.statusCode, 200);
      expect(res.body, '{"ok":true}');
      expect(res.headers['content-type'], 'application/json');
      expect(sent!.method, 'PATCH');
      expect(sent!.url, 'https://app.example.net/v1/me');
      expect(sent!.headers['Authorization'], 'Bearer tok');
      expect(utf8.decode(sent!.body!), '{"lang":"ru"}');
      expect(sent!.timeoutMs, 7000);
      expect(sent!.maxBytes, DirectNetworkClient.defaultMaxBytes);
      // Тип сети — один раз, без адреса и заголовков.
      await c.get(Uri.parse('https://app.example.net/v1/me'));
      final lines = log.entries.map((e) => e.message).toList();
      expect(lines, [
        'direct network: requests outside the vpn go over cellular',
      ]);
    },
  );

  test('bridge failures look like ordinary http failures', () async {
    DirectNetworkClient failing(String code) => DirectNetworkClient(
      timeout: const Duration(seconds: 1),
      log: AppLog(),
      send: (r) async => throw PlatformException(code: code, message: 'why'),
    );
    final url = Uri.parse('https://app.example.net/v1/me');
    await expectLater(
      failing('direct_timeout').get(url),
      throwsA(isA<TimeoutException>()),
    );
    await expectLater(
      failing('direct_no_network').get(url),
      throwsA(isA<NoDirectNetwork>()),
    );
    await expectLater(
      failing('direct_unreached').get(url),
      throwsA(
        isA<http.ClientException>()
            .having((e) => e, 'type', isNot(isA<NoDirectNetwork>()))
            .having(
              (e) => e.message,
              'message',
              'direct network: direct_unreached: why',
            ),
      ),
    );
  });
}
