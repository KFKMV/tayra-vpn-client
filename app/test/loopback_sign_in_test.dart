import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/account/loopback_sign_in.dart';

/// Возврат из браузера на loopback (account/loopback_sign_in.dart, RFC 8252): только 127.0.0.1, один запрос, срок,
/// отмена; отказы — с кодами.

const _pages = LoopbackPages(lang: 'en', done: 'Done <ok>', failed: 'Failed');

Future<(int, String)> _get(Uri url, {String method = 'GET'}) async {
  final sock = await Socket.connect(url.host, url.port);
  sock.write(
    '$method ${url.path}${url.hasQuery ? '?${url.query}' : ''} HTTP/1.1\r\n'
    'Host: ${url.host}:${url.port}\r\nConnection: close\r\n\r\n',
  );
  await sock.flush();
  final text = await utf8.decoder.bind(sock).join();
  sock.destroy();
  return (
    int.parse(text.split(' ')[1]),
    text.substring(text.indexOf('\r\n\r\n') + 4),
  );
}

Future<String> _code(Future<Object?> f) async {
  try {
    await f;
    return 'ok';
  } on LoopbackError catch (e) {
    return e.code;
  }
}

void main() {
  test(
    'one request on 127.0.0.1 with the parameters, then the listener is closed',
    () async {
      final l = await LoopbackListener.open(_pages);
      final u = l.redirectUri;
      expect(u.scheme, 'http');
      expect(u.host, '127.0.0.1');
      expect(u.path, '/tayra-sign-in');
      expect(u.port, greaterThan(0));
      final next = l.next();
      final (status, body) = await _get(
        u.replace(queryParameters: {'code': 'c1', 'state': 's1'}),
      );
      expect(status, 200);
      expect(body, contains('Done &lt;ok&gt;'));
      expect(await next, {'code': 'c1', 'state': 's1'});
      await expectLater(_get(u), throwsA(isA<SocketException>()));
    },
  );

  test('another path, another method or no parameters: loopback_request_invalid', () async {
    for (final (path, method, query) in [
      ('/other', 'GET', 'code=c'),
      ('/tayra-sign-in', 'POST', 'code=c'),
      ('/tayra-sign-in', 'GET', ''),
    ]) {
      final l = await LoopbackListener.open(_pages);
      final next = _code(l.next());
      final (status, body) = await _get(
        Uri.parse(
          '${l.redirectUri.replace(path: path)}${query.isEmpty ? '' : '?$query'}',
        ),
        method: method,
      );
      expect(status, 400);
      expect(body, contains('Failed'));
      expect(await next, LoopbackError.requestInvalid);
    }
  });

  test(
    'timeout and cancel end the wait with a code and close the listener',
    () async {
      final l = await LoopbackListener.open(_pages);
      expect(
        await _code(l.next(wait: const Duration(milliseconds: 50))),
        LoopbackError.timedOut,
      );
      await expectLater(_get(l.redirectUri), throwsA(isA<SocketException>()));
      final c = await LoopbackListener.open(_pages);
      final next = _code(c.next());
      c.cancel();
      expect(await next, LoopbackError.cancelled);
    },
  );
}
