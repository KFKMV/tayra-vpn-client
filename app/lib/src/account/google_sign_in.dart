import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:tayra_api/tayra_api.dart';

/// Попытка входа или привязки через Google (VPN-system docs/05, «Вход через Google»): authorization code + PKCE через
/// браузер (Custom Tab), без Google Play Services и закрытых библиотек.
///
/// На каждое нажатие — новая попытка: случайные code_verifier (32 байта) и state (24 байта) в base64url
/// (`Random.secure`). На панель уходят только S256 от верификатора и state; панель после Google возвращает App Link
/// `/app-return/google#google_result=<код итога>&google_state=<state>`, и приложение меняет код итога вместе с
/// верификатором. Попытка живёт в памяти процесса: приложение выгрузили, пока человек был в браузере, — ответ не к
/// чему приложить, это отказ с текстом «начните заново» и строка в журнале (не тихий пропуск). Ответ принимается один раз,
/// только своей цели ([GooglePurpose]) и не позже [ttl] (срок попытки на панели — 10 минут, `auth.GoogleAttemptTTL`).
enum GooglePurpose { signIn, link }

class GoogleAttempt {
  GoogleAttempt._(this.purpose, this.state, this.verifier, this.startedAt);

  final GooglePurpose purpose;
  final String state;
  final String verifier;
  final DateTime startedAt;

  /// S256 от верификатора (RFC 7636): base64url без «=» от SHA-256.
  String get challenge => pkceChallenge(verifier);

  /// Верификатор и state в журнал не пишутся.
  @override
  String toString() => 'GoogleAttempt(${purpose.name}, $startedAt)';
}

/// Почему ответ Google не принят.
enum GoogleRefusal { notStarted, stateMismatch, otherPurpose, expired }

sealed class GoogleTake {}

class GoogleAccepted extends GoogleTake {
  GoogleAccepted(this.result, this.verifier);
  final String result;
  final String verifier;
}

class GoogleRefused extends GoogleTake {
  GoogleRefused(this.reason);
  final GoogleRefusal reason;
}

/// Ожидающая попытка Google этого процесса (одна на приложение: новая заменяет прежнюю).
class GoogleAttempts {
  GoogleAttempts({DateTime Function()? now, Random? random})
    : _now = now ?? DateTime.now,
      _random = random ?? Random.secure();

  /// Сколько ждать возврата с Google.
  static const ttl = Duration(minutes: 10);

  final DateTime Function() _now;
  final Random _random;
  GoogleAttempt? _current;

  /// Есть ли ожидающая попытка цели [purpose].
  bool waiting(GooglePurpose purpose) => _current?.purpose == purpose;

  GoogleAttempt start(GooglePurpose purpose) {
    final a = GoogleAttempt._(purpose, _token(24), _token(32), _now());
    _current = a;
    return a;
  }

  void cancel() => _current = null;

  /// Ответ App Link с кодом итога: принят — код и верификатор (попытка израсходована); нет — причина (и тогда попытка
  /// снимается, кроме ответа другой цели: его ждёт другой экран).
  GoogleTake take(GoogleReturn r, GooglePurpose purpose) {
    final a = _current;
    if (a == null) return GoogleRefused(GoogleRefusal.notStarted);
    if (a.purpose != purpose) return GoogleRefused(GoogleRefusal.otherPurpose);
    _current = null;
    final state = r.state;
    if (state == null || !_same(state, a.state)) {
      return GoogleRefused(GoogleRefusal.stateMismatch);
    }
    if (_now().difference(a.startedAt) > ttl) {
      return GoogleRefused(GoogleRefusal.expired);
    }
    return GoogleAccepted(r.result!, a.verifier);
  }

  String _token(int n) => base64Url
      .encode(List<int>.generate(n, (_) => _random.nextInt(256)))
      .replaceAll('=', '');

  static bool _same(String a, String b) {
    if (a.length != b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) {
      d |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
    }
    return d == 0;
  }
}

/// code_challenge метода S256 (RFC 7636).
String pkceChallenge(String verifier) => base64Url
    .encode(sha256.convert(ascii.encode(verifier)).bytes)
    .replaceAll('=', '');
