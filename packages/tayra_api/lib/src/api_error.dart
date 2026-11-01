/// Ошибка запроса к API с постоянным кодом (VPN-system docs/21, «Как клиент показывает ошибку»):
///
/// - сервер ответил телом-ошибкой — его `code`, `error` и `params`;
/// - тела-ошибки нет — клиентский код по статусу: `http_<статус>` для 404, 405, 500, 502, 503, 504, иначе
///   `http_error` со статусом;
/// - запрос не дошёл — `network`;
/// - ответ 2xx не той формы — `response_invalid` (клиент старше или новее панели).
///
/// Текст на языке пользователя — ключ `errors.<код>` в ARB приложения; незнакомый код — текст сервера и код в
/// скобках (docs/05-errors.md).
class ApiException implements Exception {
  ApiException({
    required this.code,
    required this.message,
    this.status,
    this.params = const {},
    this.body = const {},
    this.retryAfter,
    this.fromServer = false,
  });

  final String code;

  /// Английский текст для журнала: от сервера (`error`) или клиентский.
  final String message;
  final int? status;
  final Map<String, Object?> params;

  /// Тело ответа-ошибки целиком: поля рядом с `code` (у 426 — `download_url`, у `trial_network_limit` — `retry_at`).
  /// Тела нет — пусто.
  final Map<String, Object?> body;

  /// Заголовок `Retry-After` у 429 и 503; нет заголовка или он не число секунд — null.
  final Duration? retryAfter;

  /// Код пришёл от сервера (иначе — клиентский: network, http_*, response_invalid).
  final bool fromServer;

  /// Клиентские коды.
  static const network = 'network';
  static const httpError = 'http_error';
  static const responseInvalid = 'response_invalid';

  /// Коды сервера, на которые клиент отвечает своим действием (VPN-system docs/21).
  static const clientUpdateRequired = 'client_update_required';
  static const sessionRequired = 'session_required';

  /// Статусы с отдельным кодом `http_<статус>` (docs/21).
  static const httpCodedStatuses = {404, 405, 500, 502, 503, 504};

  static String codeForStatus(int status) =>
      httpCodedStatuses.contains(status) ? 'http_$status' : httpError;

  @override
  String toString() =>
      'ApiException($code${status == null ? '' : ', $status'}): $message';
}
