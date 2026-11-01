import 'dart:async';

import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:tayra_api/tayra_api.dart';

import '../log.dart';
import 'platform_api.g.dart';

/// Мост «запрос мимо VPN» (pigeons/platform_api.dart, DirectHttpHostApi) — в тестах заглушка.
typedef DirectSend = Future<DirectHttpResponse> Function(DirectHttpRequest r);

/// Клиент HTTP, запросы которого идут через сеть телефона под туннелем, мимо VPN (Kotlin `DirectHttpHost`,
/// `Network.openConnection`; docs/07-configuration.md, «API мимо VPN»). Им пользуется только запасной путь
/// ([DirectRoute] у TayraApi и UpdateController): через туннель ни один адрес не ответил.
///
/// Отказы — как у обычного клиента, чтобы перебор адресов разбирал их так же: нет ответа за срок — [TimeoutException]
/// (POST без ответа не повторяется), нет сети без VPN — [NoDirectNetwork], адрес не ответил — [http.ClientException]
/// с кодом и причиной без адреса. Адрес и заголовки (токен сессии) в журнал не пишутся.
class DirectNetworkClient extends http.BaseClient {
  DirectNetworkClient({
    required this.timeout,
    required this.log,
    DirectSend? send,
    this.maxBytes = defaultMaxBytes,
  }) : _send = send ?? DirectHttpHostApi().send;

  /// Предел тела ответа: ответы API и список версий — килобайты; APK этим путём не качается.
  static const defaultMaxBytes = 4 << 20;

  final Duration timeout;
  final AppLog log;
  final int maxBytes;
  final DirectSend _send;
  String? _network;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final body = await request.finalize().toBytes();
    final DirectHttpResponse r;
    try {
      r = await _send(
        DirectHttpRequest(
          method: request.method,
          url: request.url.toString(),
          headers: request.headers,
          body: body.isEmpty ? null : body,
          timeoutMs: timeout.inMilliseconds,
          followRedirects: request.followRedirects,
          maxBytes: maxBytes,
        ),
      );
    } on PlatformException catch (e) {
      final why = 'direct network: ${e.code}: ${e.message ?? 'no details'}';
      switch (e.code) {
        case 'direct_timeout':
          throw TimeoutException(why, timeout);
        case 'direct_no_network':
          throw NoDirectNetwork(why, request.url);
        default:
          throw http.ClientException(why, request.url);
      }
    }
    // Тип сети — в журнал при первом ответе и при смене (Wi-Fi ↔ мобильная): поддержке видно, каким путём шёл запрос.
    if (r.network != _network) {
      _network = r.network;
      log.info('direct network: requests outside the vpn go over ${r.network}');
    }
    return http.StreamedResponse(
      Stream.value(r.body),
      r.status,
      contentLength: r.body.length,
      request: request,
      headers: r.headers,
    );
  }
}
