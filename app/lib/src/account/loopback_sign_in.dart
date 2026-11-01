import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// Возврат из браузера в приложение на компьютере (решение владельца 01.11.2026 для Windows; RFC 8252 «OAuth 2.0 for
/// Native Apps», 7.3; VPN-system docs/18, «Вход в приложение на компьютере»; docs/08, «Вход на Windows»). У приложения
/// Windows нет App Link, поэтому на время входа через Google или Telegram-виджет оно слушает loopback:
///
/// - только `127.0.0.1` (не все адреса и не `localhost`), порт — случайный свободный, его выбирает Windows;
/// - адрес возврата — `http://127.0.0.1:<порт>/tayra-sign-in` ([path]): панель принимает только такой;
/// - принимается **один запрос**: после него (или по сроку [timeout], или по отмене) сервер закрывается;
/// - в запросе — одноразовый код итога и state приложения: код без code_verifier (PKCE, он только в памяти приложения)
///   ничего не даёт, токенов в адресе нет;
/// - браузеру — короткая страница «вернитесь в приложение» без внешних ресурсов, без кэша и Referer.
///
/// Отказ — [LoopbackError] с постоянным кодом (docs/05-errors.md, «Вход»).
class LoopbackListener {
  LoopbackListener._(this._server, this._pages)
    : redirectUri = Uri(
        scheme: 'http',
        host: '127.0.0.1',
        port: _server.port,
        path: path,
      );

  /// Путь адреса возврата (VPN-system `auth.LoopbackPath`).
  static const path = '/tayra-sign-in';

  /// Сколько ждать браузер: срок попытки на панели (`auth.GoogleAttemptTTL`, `auth.TelegramAppAttemptTTL` — 10 минут).
  static const timeout = Duration(minutes: 10);

  final HttpServer _server;
  final LoopbackPages _pages;
  final _done = Completer<Map<String, String>>();
  var _closed = false;

  /// Сервер на `127.0.0.1` и случайном порту. Не вышло — [LoopbackError.unavailable].
  static Future<LoopbackListener> open(LoopbackPages pages) async {
    final HttpServer server;
    try {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    } on SocketException catch (e) {
      throw LoopbackError(
        LoopbackError.unavailable,
        'loopback listener is not opened: ${e.message}',
      );
    }
    final l = LoopbackListener._(server, pages);
    server.listen(
      l._serve,
      onError: (Object e) => l._finish(
        LoopbackError(LoopbackError.unavailable, 'loopback listener: $e'),
      ),
    );
    return l;
  }

  /// Адрес возврата для панели (порт — тот, что выбрала Windows при открытии; остаётся и после закрытия).
  final Uri redirectUri;

  /// Параметры запроса браузера — один раз. Не того вида ([LoopbackError.requestInvalid]), срок вышел
  /// ([LoopbackError.timedOut]) или отменён ([cancel], [LoopbackError.cancelled]) — ошибка; сервер после этого закрыт.
  Future<Map<String, String>> next({Duration wait = timeout}) =>
      _done.future.timeout(
        wait,
        onTimeout: () {
          _finish(
            LoopbackError(
              LoopbackError.timedOut,
              'the browser did not come back within ${wait.inMinutes} min',
            ),
          );
          return _done.future;
        },
      );

  /// Отмена (пользователь нажал «Отмена»): ожидание кончается [LoopbackError.cancelled], сервер закрывается.
  void cancel() => _finish(
    LoopbackError(LoopbackError.cancelled, 'the sign-in was cancelled'),
  );

  Future<void> _serve(HttpRequest req) async {
    if (_closed || _done.isCompleted) {
      // Второй запрос (браузер просит favicon и т. п.): сервер уже закрывается, ответа не будет.
      req.response.statusCode = HttpStatus.gone;
      await _respond(req, _pages.failed);
      return;
    }
    final ok =
        req.method == 'GET' &&
        req.uri.path == path &&
        req.uri.queryParameters.isNotEmpty;
    req.response.statusCode = ok ? HttpStatus.ok : HttpStatus.badRequest;
    await _respond(req, ok ? _pages.done : _pages.failed);
    _finish(
      ok
          ? req.uri.queryParameters
          : LoopbackError(
              LoopbackError.requestInvalid,
              'the browser came back with ${req.method} to another address or without parameters',
            ),
    );
  }

  Future<void> _respond(HttpRequest req, String text) async {
    final page =
        '<!doctype html><html lang="${_pages.lang}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width"><title>Tayra VPN</title></head>'
        '<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem">'
        '<h1 style="font-size:1.4rem">Tayra VPN</h1><p>${const HtmlEscape().convert(text)}</p></body></html>';
    req.response.headers
      ..contentType = ContentType.html
      ..set('Cache-Control', 'no-store')
      ..set('Referrer-Policy', 'no-referrer')
      ..set('X-Content-Type-Options', 'nosniff');
    try {
      req.response.write(page);
      await req.response.close();
    } on Object {
      // Браузер закрыл соединение раньше ответа: страница не нужна, итог запроса уже принят (_finish).
    }
  }

  void _finish(Object result) {
    if (!_done.isCompleted) {
      if (result is Map<String, String>) {
        _done.complete(result);
      } else {
        _done.completeError(result);
      }
    }
    unawaited(close());
  }

  /// Закрыть сервер (повторно — ничего).
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _server.close(force: true);
  }
}

/// Тексты страницы браузеру после возврата (на языке интерфейса).
class LoopbackPages {
  const LoopbackPages({
    required this.lang,
    required this.done,
    required this.failed,
  });

  final String lang;
  final String done;
  final String failed;
}

/// Отказ возврата на loopback с постоянным кодом (docs/05-errors.md, «Вход»).
class LoopbackError implements Exception {
  LoopbackError(this.code, this.message);

  final String code;
  final String message;

  /// Сервер на 127.0.0.1 не открылся.
  static const unavailable = 'loopback_unavailable';

  /// Браузер не вернулся за [LoopbackListener.timeout].
  static const timedOut = 'loopback_timeout';

  /// Запрос не на [LoopbackListener.path], не GET или без параметров.
  static const requestInvalid = 'loopback_request_invalid';

  /// Пользователь отменил вход: не ошибка для экрана, строка журнала.
  static const cancelled = 'loopback_cancelled';

  @override
  String toString() => 'LoopbackError($code: $message)';
}
