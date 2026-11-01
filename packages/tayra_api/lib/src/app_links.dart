// Пути App Link кабинета, которые открывает приложение (VPN-system docs/18, «Кабинет в браузере»; план #91, S19,
// S20; web/cabinet/src/features/app/app-links.ts):
//
//   - вход через Telegram: приложение открывает мост `<кабинет>/login/telegram-app?state=<state>`, кабинет ведёт на
//     oauth.telegram.org с возвратом на `<кабинет>/app-return/telegram?tg_state=<state>#tgAuthResult=<base64url JSON>`.
//     state создаёт и проверяет приложение (кабинет его только передаёт): чужой или старый state — отказ, данные
//     Telegram не отправляются;
//   - вход и привязка через Google (VPN-system docs/05, «Вход через Google»): приложение открывает адрес Google из
//     `POST /v1/auth/google/start` (или `/v1/me/google/link`), панель после Google возвращает на
//     `<кабинет>/app-return/google#google_result=<код итога>&google_state=<state>` (или `#google_error=<код>`, когда
//     попытку не найти). state и code_verifier создаёт и хранит приложение; код итога без верификатора бесполезен;
//   - после оплаты: `<кабинет>/app-return/payment?payment=<номер>` — «Вернуться в приложение» на странице
//     `/pay/return?from=app` кабинета.
//
// Ссылка не с адреса кабинета или другой путь — не наша: [AppReturn.parse] отвечает null, вызывающий пишет это в
// журнал. Наша, но испорченная — [FormatException] с причиной.

import 'dart:convert';
import 'dart:math';

/// Путь моста входа через Telegram на кабинете.
const telegramBridgePath = '/login/telegram-app';

/// Префикс путей App Link (`api.AppLinkPrefix`).
const appLinkPrefix = '/app-return/';
const appReturnTelegramPath = '/app-return/telegram';
const appReturnPaymentPath = '/app-return/payment';
const appReturnGooglePath = '/app-return/google';

/// state приложения: base64url, 16–128 знаков (как проверяет кабинет).
final appStatePattern = RegExp(r'^[A-Za-z0-9_-]{16,128}$');

/// Новый state: 24 случайных байта (`Random.secure`) в base64url без «=» — 32 знака.
String newAppState([Random? random]) {
  final r = random ?? Random.secure();
  final bytes = List<int>.generate(24, (_) => r.nextInt(256));
  return base64Url.encode(bytes).replaceAll('=', '');
}

/// Адрес моста входа через Telegram для приложения.
Uri telegramBridgeUrl(Uri cabinet, String state) {
  if (!appStatePattern.hasMatch(state)) {
    throw ArgumentError.value(state, 'state', 'not base64url of 16..128 chars');
  }
  return cabinet.replace(
    path: telegramBridgePath,
    queryParameters: {'state': state},
  );
}

/// Разобранная ссылка возврата в приложение.
sealed class AppReturn {
  /// [link] — адрес, которым система открыла приложение; [cabinet] — origin кабинета (`cabinet_url` из
  /// `GET /v1/config`). Не наш адрес — null.
  static AppReturn? parse(Uri link, {required Uri cabinet}) {
    if (link.scheme != 'https' ||
        link.host.toLowerCase() != cabinet.host.toLowerCase() ||
        (link.hasPort ? link.port : 443) !=
            (cabinet.hasPort ? cabinet.port : 443)) {
      return null;
    }
    switch (link.path) {
      case appReturnTelegramPath:
        return TelegramReturn._parse(link);
      case appReturnGooglePath:
        return GoogleReturn._parse(link);
      case appReturnPaymentPath:
        final raw = link.queryParameters['payment'];
        final id = raw == null ? null : int.tryParse(raw);
        if (raw != null && (id == null || id < 1)) {
          throw FormatException(
            'payment return: payment "$raw" is not a payment number',
          );
        }
        return PaymentReturn(id);
    }
    return null;
  }
}

/// Ответ Telegram для входа: state приложения и поля виджета как есть (подпись — по значениям полей).
class TelegramReturn extends AppReturn {
  TelegramReturn(this.state, this.fields);

  factory TelegramReturn._parse(Uri link) {
    final state = link.queryParameters['tg_state'];
    if (state == null || !appStatePattern.hasMatch(state)) {
      throw const FormatException(
        'telegram return: tg_state is missing or malformed',
      );
    }
    final fragment = Uri.splitQueryString(link.fragment);
    final raw = fragment['tgAuthResult'];
    if (raw == null || raw.isEmpty) {
      throw const FormatException(
        'telegram return: no tgAuthResult in the fragment',
      );
    }
    return TelegramReturn(state, decodeTelegramAuthResult(raw));
  }

  final String state;

  /// id, first_name, username, auth_date, hash … — строки и числа.
  final Map<String, Object> fields;

  /// Данные Telegram и подпись в журнал не пишутся.
  @override
  String toString() => 'TelegramReturn(${fields.length} fields)';
}

/// Возврат с Google: код итога и state приложения ([result] не null) или код ошибки панели ([error] не null) — попытку на
/// панели не нашли (`google_attempt_invalid`, `sign_in_blocked`, `internal_error`).
class GoogleReturn extends AppReturn {
  GoogleReturn({this.result, this.state, this.error});

  factory GoogleReturn._parse(Uri link) {
    final f = Uri.splitQueryString(link.fragment);
    final result = f['google_result'];
    if (result != null && result.isNotEmpty) {
      final state = f['google_state'];
      if (state == null || !appStatePattern.hasMatch(state)) {
        throw const FormatException(
          'google return: google_state is missing or malformed',
        );
      }
      return GoogleReturn(result: result, state: state);
    }
    final error = f['google_error'];
    if (error != null && RegExp(r'^[a-z0-9_]{1,64}$').hasMatch(error)) {
      return GoogleReturn(error: error);
    }
    throw const FormatException(
      'google return: no google_result or google_error in the fragment',
    );
  }

  final String? result;
  final String? state;
  final String? error;

  /// Код итога в журнал не пишется.
  @override
  String toString() =>
      error == null ? 'GoogleReturn(result)' : 'GoogleReturn(error $error)';
}

/// Возврат после оплаты; [paymentId] null — кабинет не передал номер (страница состояния платежа — в кабинете).
class PaymentReturn extends AppReturn {
  PaymentReturn(this.paymentId);
  final int? paymentId;

  @override
  String toString() => 'PaymentReturn($paymentId)';
}

/// `tgAuthResult`: base64 (url или обычный, с «=» и без) от JSON-объекта со строками и числами; обязательны id,
/// auth_date и hash.
Map<String, Object> decodeTelegramAuthResult(String raw) {
  if (!RegExp(r'^[A-Za-z0-9_\-+/]*={0,2}$').hasMatch(raw)) {
    throw const FormatException('tgAuthResult is not base64');
  }
  var b64 = raw.replaceAll('-', '+').replaceAll('_', '/').replaceAll('=', '');
  b64 = b64.padRight((b64.length + 3) ~/ 4 * 4, '=');
  final Object? v;
  try {
    v = jsonDecode(utf8.decode(base64.decode(b64)));
  } on FormatException catch (e) {
    throw FormatException('tgAuthResult is not base64 JSON: ${e.message}');
  }
  if (v is! Map<String, Object?>) {
    throw const FormatException('tgAuthResult is not an object');
  }
  final out = <String, Object>{};
  for (final MapEntry(:key, :value) in v.entries) {
    if (value is! String && value is! num) {
      throw FormatException(
        'tgAuthResult field $key is not a string or number',
      );
    }
    out[key] = value!;
  }
  for (final k in const ['id', 'auth_date', 'hash']) {
    if (!out.containsKey(k)) {
      throw const FormatException('tgAuthResult has no id, auth_date or hash');
    }
  }
  return out;
}
