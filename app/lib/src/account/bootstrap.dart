import 'dart:convert';
import 'dart:io' show gzip;
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:tayra_api/tayra_api.dart';

/// Первый вход без доступа к панели через Telegram-бота (VPN-system docs/05, «Вход и безопасность аккаунта»; docs/21,
/// `POST /v1/bot/app-bootstrap`; internal/appbootstrap; план #91, Ф2-4; docs/07-configuration.md, «Вход через бота без
/// панели»).
///
/// Приложение создаёт пару ключей X25519 ([BootstrapKeys.start]): закрытый ключ остаётся в Keystore, открытый — в
/// ссылке `t.me/<бот>?start=app_<ключ>`. Бот (он ходит к панели со стороны сервера) присылает упаковку `TAYRA1.…` —
/// сессию, устройство `app`, стартовую ленту native-v1 и адреса API и подписок, зашифрованные этим открытым ключом:
///
///     общий секрет = X25519(закрытый ключ приложения, одноразовый ключ сервера)
///     ключ         = HKDF-SHA-256(секрет, соль = ключ сервера ‖ ключ приложения, info = [bootstrapInfo])
///     содержимое   = gunzip(AES-256-GCM(ключ, nonce, шифр, доп. данные = [bootstrapInfo]))
///
/// Прочитать упаковку может только этот телефон. Принятая упаковка гасит ключ: второй раз её не применить. Ни упаковка,
/// ни её содержимое не пишутся в журнал.
///
/// Стартовая лента — байтами как есть ([BootstrapPayload.feed], [rawJsonValue]): с 01.11.2026 панель подписывает её своим
/// ключом (`feed_sig`, VPN-system `APP_BOOTSTRAP_FEED_KEY`), и служба Windows принимает ленту только с этой подписью над
/// теми же байтами (`feed.start`, docs/08, «Вход на Windows»). Подписи нет (панель без ключа) — [BootstrapPayload.feedSignature]
/// null.

/// Начало текста упаковки (`appbootstrap.Prefix`).
const bootstrapPrefix = 'TAYRA1.';

/// Строка формата для HKDF и AES-GCM (`appbootstrap.Info`).
const bootstrapInfo = 'tayra-app-bootstrap-v1';

/// Версия содержимого упаковки, которую понимает эта сборка (`appbootstrap.Version`).
const bootstrapVersion = 1;

/// Префикс параметра start ссылки на бота (`appbootstrap.StartPrefix`).
const bootstrapStartPrefix = 'app_';

/// Сколько ждём упаковку после «Войти через Telegram-бота»: столько же, сколько бот ждёт ответа на вопрос
/// (`tgbot.LinkConfirmTTL`, 10 минут), плюс срок упаковки (`APP_BOOTSTRAP_TTL`, 10 минут) — ключ старше не нужен
/// никому, он удаляется ([BootstrapKeys.pending]).
const bootstrapKeyTtl = Duration(minutes: 20);

/// Отказ упаковки с постоянным кодом (docs/05-errors.md, «Вход через бота без панели»).
class BootstrapError implements Exception {
  BootstrapError(this.code, this.message);

  final String code;
  final String message;

  static const notStarted = 'bootstrap_not_started';
  static const invalid = 'bootstrap_package_invalid';
  static const foreign = 'bootstrap_package_foreign';
  static const expired = 'bootstrap_package_expired';
  static const unsupported = 'bootstrap_package_unsupported';
  static const clipboardEmpty = 'bootstrap_clipboard_empty';
  static const storeFailed = 'bootstrap_store_failed';

  @override
  String toString() => 'BootstrapError($code: $message)';
}

/// Содержимое упаковки (`appbootstrap.Payload`). В журнал не пишется ([toString] — без токена и адресов).
class BootstrapPayload {
  BootstrapPayload({
    required this.createdAt,
    required this.expiresAt,
    required this.userId,
    required this.sessionToken,
    required this.sessionFirstUseBy,
    required this.deviceId,
    required this.deviceName,
    required this.configUrl,
    required this.feed,
    required this.feedNodes,
    required this.feedNodesTotal,
    required this.apiEndpoints,
    required this.subEndpoints,
    required this.feedSignature,
  });

  final DateTime createdAt;
  final DateTime expiresAt;
  final int userId;
  final String sessionToken;
  final DateTime sessionFirstUseBy;
  final int deviceId;
  final String deviceName;
  final Uri configUrl;

  /// Лента native-v1 (JSON) — как её получила бы служба по `config_url`; возможно, урезанная по местам. Байты — ровно
  /// те, что в упаковке (их подписала панель).
  final Uint8List feed;

  /// Подпись панели над лентой (`feed_sig`, base64url Ed25519; docs/08, «Вход на Windows»); null — панель не подписала.
  final String? feedSignature;
  final int feedNodes;
  final int feedNodesTotal;
  final List<Uri> apiEndpoints;
  final List<Uri> subEndpoints;

  /// Лента урезана, чтобы упаковка поместилась в сообщение Telegram: полная придёт через туннель.
  bool get partialFeed => feedNodes < feedNodesTotal;

  /// Неверное поле — [FormatException] с путём (без значения). [feedBytes] — байты поля `feed` из текста упаковки
  /// ([rawJsonValue]); null — лента берётся из разобранного JSON (тесты без текста).
  factory BootstrapPayload.fromJson(Object? json, {Uint8List? feedBytes}) {
    final r = JsonReader.of(json, 'bootstrap');
    final version = r.integer('v');
    if (version != bootstrapVersion) {
      throw BootstrapError(
        BootstrapError.unsupported,
        'package version $version, this build reads $bootstrapVersion',
      );
    }
    final session = r.object('session');
    final device = r.object('device');
    final feed = r.value('feed');
    if (feed is! Map<String, Object?>) {
      throw const FormatException('bootstrap.feed is not an object');
    }
    List<Uri> urls(String key) => [
      for (final s in r.strings(key))
        Uri.tryParse(s) ??
            (throw FormatException('bootstrap.$key has a bad address')),
    ];
    return BootstrapPayload(
      createdAt: r.dateTime('created_at'),
      expiresAt: r.dateTime('expires_at'),
      userId: r.integer('user_id'),
      sessionToken: session.string('token'),
      sessionFirstUseBy: session.dateTime('first_use_by'),
      deviceId: device.integer('id'),
      deviceName: device.string('name'),
      configUrl: Uri.parse(device.string('config_url')),
      feed: feedBytes ?? Uint8List.fromList(utf8.encode(jsonEncode(feed))),
      feedSignature: r.optString('feed_sig'),
      feedNodes: r.integer('feed_nodes'),
      feedNodesTotal: r.integer('feed_nodes_total'),
      apiEndpoints: urls('api_endpoints'),
      subEndpoints: urls('sub_endpoints'),
    );
  }

  @override
  String toString() =>
      'BootstrapPayload(user $userId, device $deviceId, $feedNodes of $feedNodesTotal places, until $expiresAt)';
}

/// Ожидающий вход: закрытый ключ и когда он создан.
class BootstrapKey {
  BootstrapKey(this.privateKey, this.createdAt);

  final List<int> privateKey;
  final DateTime createdAt;
}

/// Хранилище ключа ожидающего входа (в приложении — Keystore, в тестах — память).
abstract interface class BootstrapKeyStore {
  Future<BootstrapKey?> read();
  Future<void> write(BootstrapKey key);
  Future<void> delete();
}

class SecureBootstrapKeyStore implements BootstrapKeyStore {
  SecureBootstrapKeyStore([FlutterSecureStorage? storage])
    : _storage = storage ?? const FlutterSecureStorage();

  final FlutterSecureStorage _storage;
  static const _key = 'bootstrap_key';

  /// Испорченная запись — [FormatException]: вызывающий пишет её в журнал и начинает вход заново.
  @override
  Future<BootstrapKey?> read() async {
    final raw = await _storage.read(key: _key);
    if (raw == null) return null;
    final r = JsonReader.of(jsonDecode(raw), 'bootstrap_key');
    return BootstrapKey(
      base64Url.decode(base64Url.normalize(r.string('private_key'))),
      r.dateTime('created_at'),
    );
  }

  @override
  Future<void> write(BootstrapKey key) => _storage.write(
    key: _key,
    value: jsonEncode({
      'private_key': base64Url.encode(key.privateKey),
      'created_at': key.createdAt.toUtc().toIso8601String(),
    }),
  );

  @override
  Future<void> delete() => _storage.delete(key: _key);
}

class MemoryBootstrapKeyStore implements BootstrapKeyStore {
  MemoryBootstrapKeyStore([this.key]);

  BootstrapKey? key;

  @override
  Future<BootstrapKey?> read() async => key;

  @override
  Future<void> write(BootstrapKey k) async => key = k;

  @override
  Future<void> delete() async => key = null;
}

/// Ключ ожидающего входа и разбор упаковки.
class BootstrapKeys {
  BootstrapKeys(this.store, {DateTime Function()? clock})
    : _clock = clock ?? DateTime.now;

  final BootstrapKeyStore store;
  final DateTime Function() _clock;

  static final _x25519 = X25519();

  /// Новая пара ключей (прежняя — заменяется: упаковка к ней больше не подойдёт) и ссылка на бота [bot].
  Future<Uri> start(String bot) async {
    final kp = await _x25519.newKeyPair();
    final priv = await kp.extractPrivateKeyBytes();
    final pub = (await kp.extractPublicKey()).bytes;
    await store.write(BootstrapKey(priv, _clock()));
    return startLink(bot, pub);
  }

  /// Ссылка на бота [bot] для ожидающего входа (тот же ключ: «Открыть бота ещё раз»). Нет входа — [BootstrapError].
  Future<Uri> linkFor(String bot) async {
    final k = await pending();
    final kp = await _x25519.newKeyPairFromSeed(k.privateKey);
    return startLink(bot, (await kp.extractPublicKey()).bytes);
  }

  /// Вход завершён или отменён: ключ удаляется — упаковка к нему больше не подойдёт.
  Future<void> finish() => store.delete();

  /// `https://t.me/<бот>?start=app_<открытый ключ base64url без «=»>`.
  static Uri startLink(String bot, List<int> publicKey) => Uri(
    scheme: 'https',
    host: 't.me',
    path: '/$bot',
    queryParameters: {
      'start':
          bootstrapStartPrefix +
          base64Url.encode(publicKey).replaceAll('=', ''),
    },
  );

  /// Ключ ожидающего входа; нет его или он старше [bootstrapKeyTtl] — [BootstrapError.notStarted] (старый удаляется).
  Future<BootstrapKey> pending() async {
    final BootstrapKey? k;
    try {
      k = await store.read();
    } on Object catch (e) {
      await store.delete();
      throw BootstrapError(
        BootstrapError.notStarted,
        'the pending sign-in key is not readable ($e)',
      );
    }
    if (k == null) {
      throw BootstrapError(BootstrapError.notStarted, 'no sign-in is pending');
    }
    if (_clock().difference(k.createdAt) > bootstrapKeyTtl) {
      await store.delete();
      throw BootstrapError(
        BootstrapError.notStarted,
        'the pending sign-in is older than ${bootstrapKeyTtl.inMinutes} min',
      );
    }
    return k;
  }

  /// Текст упаковки в [text] (буфер обмена, поле ввода): слово с [bootstrapPrefix]. Скопированное целиком сообщение бота
  /// или код, разбитый переводами строк при ручном копировании, — тоже: сначала слово как есть, а не длинное — вместе с
  /// продолжением после пробелов (упаковка в сообщении бота — последней).
  static String? find(String text) {
    final re = RegExp(r'TAYRA1\.[A-Za-z0-9_-]+');
    final asIs = re.firstMatch(text)?.group(0);
    final joined = re.firstMatch(text.split(RegExp(r'\s+')).join())?.group(0);
    if (asIs == null) return joined;
    return joined != null && joined.length > asIs.length && !_complete(asIs)
        ? joined
        : asIs;
  }

  /// Длина слова похожа на целую упаковку: base64url ключа сервера, nonce и тега (60 байт) и не обрывается на остатке 1.
  static bool _complete(String word) {
    final n = word.length - bootstrapPrefix.length;
    return n >= 80 && n % 4 != 1;
  }

  /// Расшифровка и разбор упаковки [text] ключом [key]. Не наш формат — [BootstrapError.invalid]; не тот ключ —
  /// [BootstrapError.foreign]; срок прошёл — [BootstrapError.expired]; новая версия — [BootstrapError.unsupported].
  Future<BootstrapPayload> open(String text, BootstrapKey key) async {
    final found = find(text);
    if (found == null) {
      throw BootstrapError(BootstrapError.invalid, 'no $bootstrapPrefix text');
    }
    final Uint8List raw;
    try {
      raw = base64Url.decode(
        base64Url.normalize(found.substring(bootstrapPrefix.length)),
      );
    } on FormatException {
      throw BootstrapError(BootstrapError.invalid, 'not base64url');
    }
    if (raw.length < 32 + 12 + 16) {
      throw BootstrapError(BootstrapError.invalid, 'too short');
    }
    final serverPub = raw.sublist(0, 32);
    final nonce = raw.sublist(32, 44);
    final body = raw.sublist(44);
    final List<int> plain;
    try {
      final kp = await _x25519.newKeyPairFromSeed(key.privateKey);
      final appPub = (await kp.extractPublicKey()).bytes;
      final shared = await _x25519.sharedSecretKey(
        keyPair: kp,
        remotePublicKey: SimplePublicKey(serverPub, type: KeyPairType.x25519),
      );
      final aesKey = await Hkdf(hmac: Hmac.sha256(), outputLength: 32)
          .deriveKey(
            secretKey: shared,
            nonce: [...serverPub, ...appPub],
            info: utf8.encode(bootstrapInfo),
          );
      plain = await AesGcm.with256bits().decrypt(
        SecretBox(
          body.sublist(0, body.length - 16),
          nonce: nonce,
          mac: Mac(body.sublist(body.length - 16)),
        ),
        secretKey: aesKey,
        aad: utf8.encode(bootstrapInfo),
      );
    } on SecretBoxAuthenticationError {
      throw BootstrapError(
        BootstrapError.foreign,
        'the package does not open with the pending key',
      );
    }
    final BootstrapPayload p;
    try {
      final text = utf8.decode(gzip.decode(plain));
      final feed = rawJsonValue(text, 'feed');
      if (feed == null) {
        throw const FormatException('bootstrap.feed is not in the package');
      }
      p = BootstrapPayload.fromJson(
        jsonDecode(text),
        feedBytes: Uint8List.fromList(utf8.encode(feed)),
      );
    } on BootstrapError {
      rethrow;
    } on Object catch (e) {
      throw BootstrapError(
        BootstrapError.invalid,
        'the content is not read: $e',
      );
    }
    if (!_clock().isBefore(p.expiresAt)) {
      throw BootstrapError(
        BootstrapError.expired,
        'the package expired at ${p.expiresAt.toUtc().toIso8601String()}',
      );
    }
    return p;
  }
}

/// Текст значения ключа [key] верхнего уровня JSON-объекта [json] как есть (без разбора и повторного кодирования) или
/// null — ключа нет или текст не объект. Нужен для подписи стартовой ленты: служба Windows проверяет подпись панели над
/// байтами ленты, а `jsonEncode(jsonDecode(…))` их меняет (экранирование, числа). Текст считается корректным JSON (его
/// уже разобрал `jsonDecode`); ошибка формы — [FormatException].
String? rawJsonValue(String json, String key) {
  var i = 0;
  void ws() {
    while (i < json.length && ' \t\r\n'.contains(json[i])) {
      i++;
    }
  }

  /// Конец строки, начатой кавычкой в позиции i.
  int stringEnd(int from) {
    var j = from + 1;
    while (j < json.length) {
      final c = json[j];
      if (c == '\\') {
        j += 2;
        continue;
      }
      if (c == '"') return j + 1;
      j++;
    }
    throw const FormatException('unterminated JSON string');
  }

  /// Конец значения, которое начинается в позиции from.
  int valueEnd(int from) {
    final c = json[from];
    if (c == '"') return stringEnd(from);
    if (c == '{' || c == '[') {
      var depth = 0;
      var j = from;
      while (j < json.length) {
        final d = json[j];
        if (d == '"') {
          j = stringEnd(j);
          continue;
        }
        if (d == '{' || d == '[') depth++;
        if (d == '}' || d == ']') {
          depth--;
          if (depth == 0) return j + 1;
        }
        j++;
      }
      throw const FormatException('unterminated JSON value');
    }
    var j = from;
    while (j < json.length && !',}] \t\r\n'.contains(json[j])) {
      j++;
    }
    return j;
  }

  ws();
  if (i >= json.length || json[i] != '{') return null;
  i++;
  while (true) {
    ws();
    if (i >= json.length) {
      throw const FormatException('unterminated JSON object');
    }
    if (json[i] == '}') return null;
    if (json[i] != '"') throw const FormatException('JSON object key expected');
    final keyEnd = stringEnd(i);
    final name = jsonDecode(json.substring(i, keyEnd)) as String;
    i = keyEnd;
    ws();
    if (i >= json.length || json[i] != ':') {
      throw const FormatException('":" expected');
    }
    i++;
    ws();
    final start = i;
    i = valueEnd(start);
    if (name == key) return json.substring(start, i);
    ws();
    if (i < json.length && json[i] == ',') i++;
  }
}
