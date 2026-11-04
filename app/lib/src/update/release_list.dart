// Подписанный список версий (VPN-system docs/16, «Подписанный список версий»; internal/release — те же правила):
// разбор файла, проверка подписи Ed25519 вписанными ключами, правила отказа (чужой package, истёкший срок, откат
// номера списка), выбор выпуска по каналу и файла по ABI устройства.
//
// Чистый Dart без Flutter: проверяют обычные тесты на векторах, подписанных releasesign (test/release_list_test.dart).

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';

/// Версия формата: поле `format` и приставка подписываемого сообщения (`release.ListFormat`).
const releaseListFormat = 'tayra-release-list-v1';

/// Имя пакета приложения: список подписывается для него (`release.AndroidPackage`).
const releasePackage = 'com.tayravpn.app';

/// Откуда разрешены APK (`release.DownloadOrigin`).
const releaseDownloadOrigin = 'https://dl.tayravpn.com';

/// Каналы обновлений — варианты локальной настройки `update_channel`.
const updateChannelStable = 'stable';
const updateChannelBeta = 'beta';

/// Отказ обновления с постоянным кодом (docs/05-errors.md, «Обновления»). [message] — причина для журнала (без
/// адресов резервного хранилища).
class UpdateError implements Exception {
  UpdateError(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'UpdateError($code): $message';
}

/// Коды отказа списка.
abstract final class UpdateCodes {
  static const listUnavailable = 'update_list_unavailable';
  static const listInvalid = 'update_list_invalid';
  static const listSignatureInvalid = 'update_list_signature_invalid';
  static const listWrongApp = 'update_list_wrong_app';
  static const listExpired = 'update_list_expired';
  static const listRollback = 'update_list_rollback';
  static const abiUnavailable = 'update_abi_unavailable';
  static const downloadFailed = 'update_download_failed';
  static const storageFailed = 'update_storage_failed';
  static const sizeMismatch = 'update_size_mismatch';
  static const hashMismatch = 'update_hash_mismatch';
  static const certMismatch = 'update_cert_mismatch';
  static const apkInvalid = 'update_apk_invalid';
  static const installFailed = 'update_install_failed';
  static const installAborted = 'update_install_aborted';
  static const installBlocked = 'update_install_blocked';

  /// Установку запретил «Автоблокировщик» Samsung (One UI 6+): текст с путём в настройках (InstallStatus.kt).
  static const installBlockedAutoBlocker =
      'update_install_blocked_auto_blocker';
  static const installConflict = 'update_install_conflict';
  static const installIncompatible = 'update_install_incompatible';
  static const installInvalid = 'update_install_invalid';
  static const installStorage = 'update_install_storage';
  static const settingsUnavailable = 'update_settings_unavailable';

  /// Коды службы Windows (W4, update.*; core/winsvc/update.go).
  static const off = 'update_off';
  static const busy = 'update_busy';
  static const notAvailable = 'update_not_available';
  static const signatureInvalid = 'update_signature_invalid';
  static const installerFailed = 'update_installer_failed';

  /// Все коды, которые видит пользователь: у каждого — текст en и ru (test/l10n_test.dart).
  static const all = [
    listUnavailable, listInvalid, listSignatureInvalid, listWrongApp, //
    listExpired, listRollback, abiUnavailable, downloadFailed,
    storageFailed, sizeMismatch, hashMismatch, certMismatch, apkInvalid,
    installFailed, installAborted, installBlocked, installBlockedAutoBlocker,
    installConflict,
    installIncompatible,
    installInvalid,
    installStorage,
    settingsUnavailable,
    off, busy, notAvailable, signatureInvalid, installerFailed, //
  ];
}

/// APK одного ABI (или главный файл выпуска).
class ReleaseFile {
  const ReleaseFile({
    required this.url,
    required this.sizeBytes,
    required this.sha256,
  });

  final Uri url;
  final int sizeBytes;

  /// SHA-256 файла, 64 знака hex в нижнем регистре.
  final String sha256;
}

/// Выпуск канала.
class ReleaseEntry {
  const ReleaseEntry({
    required this.version,
    required this.versionCode,
    required this.published,
    required this.main,
    required this.signingCertSha256,
    required this.abis,
    this.notes,
  });

  /// versionName, 1.2.3.
  final String version;

  /// Номер сборки (`+N` в pubspec.yaml, [appVersionCode]): новее — только если больше установленного.
  final int versionCode;

  /// Дата выпуска YYYY-MM-DD (UTC).
  final DateTime published;

  /// Главный файл: по нему обновляется устройство, если [abis] нет (списки до 25.10.2026).
  final ReleaseFile main;

  /// SHA-256 сертификата подписи APK (тот же у всех файлов выпуска).
  final String signingCertSha256;

  /// Файлы по ABI; null — поля `abis` в списке нет.
  final Map<String, ReleaseFile>? abis;

  /// Заметки выпуска по языкам (`notes`, с 26.10.2026): код языка → обычный текст, строки через `\n`. null — заметок
  /// нет (выпуск без описания или список до 26.10.2026): показывается только номер версии. Текст для языка
  /// интерфейса — [releaseNotesFor].
  final Map<String, String>? notes;
}

/// Текст заметок для языка интерфейса и на каком языке он взят.
typedef ReleaseNotes = ({String text, String lang});

/// Явное правило выбора языка заметок (docs/07-configuration.md, «Обновления»): текст на языке интерфейса [lang]; его
/// нет — `en`, затем `ru` (на них CI пишет описание выпуска); нет и их — null. Заметок нет — null. Взят не язык
/// интерфейса — это пишет в журнал вызывающий ([ReleaseNotes.lang] != [lang]).
ReleaseNotes? releaseNotesFor(Map<String, String>? notes, String lang) {
  if (notes == null) return null;
  for (final l in [lang, 'en', 'ru']) {
    final t = notes[l];
    if (t != null) return (text: t, lang: l);
  }
  return null;
}

final _notesLangRe = RegExp(r'^[a-z]{2}$');

/// Принятый список версий.
class ReleaseList {
  const ReleaseList({
    required this.sequence,
    required this.signedAt,
    required this.expiresAt,
    required this.stable,
    required this.beta,
    required this.keyId,
  });

  final int sequence;
  final DateTime signedAt;
  final DateTime expiresAt;
  final ReleaseEntry? stable;
  final ReleaseEntry? beta;

  /// Ключ, чья подпись принята (для журнала).
  final String keyId;
}

/// key_id ключа: первые 8 байт SHA-256 открытого ключа, hex (`release.KeyID`).
String releaseKeyId(List<int> publicKey) =>
    crypto.sha256.convert(publicKey).toString().substring(0, 16);

/// Открытый ключ из `releasesign pubkey`: base64 32 байт. Неверный — [FormatException].
Uint8List parseReleasePublicKey(String s) {
  final Uint8List b;
  try {
    b = base64.decode(s.trim());
  } on FormatException {
    throw const FormatException(
      'RELEASE_LIST_PUBKEYS: a key is not base64 (releasesign pubkey)',
    );
  }
  if (b.length != 32) {
    throw FormatException(
      'RELEASE_LIST_PUBKEYS: a key is ${b.length} bytes, expected 32 (releasesign pubkey)',
    );
  }
  return b;
}

final _versionRe = RegExp(r'^\d+\.\d+\.\d+$');
final _dateRe = RegExp(r'^\d{4}-\d{2}-\d{2}$');
final _hex64Re = RegExp(r'^[0-9a-f]{64}$');

/// ABI, для которых в списке может быть файл (`release.KnownABIs`).
const knownAbis = ['arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'];

/// Проверяет файл списка версий: хотя бы одна подпись вписанным ключом верна (подписи незнакомыми ключами
/// пропускаются — смена ключа; неверная подпись вписанным — отказ), payload — верный список для [releasePackage], срок
/// не истёк к [now], номер не меньше [minSequence] (0 — список ещё не принимался).
///
/// Незнакомые поля payload пропускаются со строкой в [note]: иначе следующее расширение формата отрезало бы уже
/// установленные приложения от обновлений (releasesign, наоборот, строг: он пишет списки). Отказ — [UpdateError].
Future<ReleaseList> verifyReleaseList(
  List<int> file, {
  required List<Uint8List> trusted,
  required DateTime now,
  required int minSequence,
  required void Function(String) note,
}) async {
  final Object? env;
  try {
    env = jsonDecode(utf8.decode(file));
  } on FormatException catch (e) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      'file is not JSON: ${e.message}',
    );
  }
  if (env is! Map<String, Object?>) {
    throw UpdateError(UpdateCodes.listInvalid, 'file is not a JSON object');
  }
  final payloadB64 = env['payload'];
  final sigs = env['signatures'];
  if (payloadB64 is! String || sigs is! List<Object?>) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      'file has no payload string or signatures list',
    );
  }
  final Uint8List payload;
  try {
    payload = base64.decode(payloadB64);
  } on FormatException {
    throw UpdateError(UpdateCodes.listInvalid, 'payload is not base64');
  }
  final keys = {for (final k in trusted) releaseKeyId(k): k};
  final message = Uint8List.fromList([
    ...utf8.encode('$releaseListFormat\n'),
    ...payload,
  ]);
  final ed = Ed25519();
  String? accepted;
  for (final s in sigs) {
    if (s is! Map<String, Object?>) {
      throw UpdateError(
        UpdateCodes.listInvalid,
        'a signature is not an object',
      );
    }
    final id = s['key_id'];
    final key = keys[id];
    if (key == null) continue;
    final alg = s['alg'];
    final raw = s['sig'];
    Uint8List? sig;
    if (raw is String) {
      try {
        sig = base64.decode(raw);
      } on FormatException {
        sig = null;
      }
    }
    final ok =
        alg == 'ed25519' &&
        sig != null &&
        sig.length == 64 &&
        await ed.verify(
          message,
          signature: Signature(
            sig,
            publicKey: SimplePublicKey(key, type: KeyPairType.ed25519),
          ),
        );
    if (!ok) {
      throw UpdateError(
        UpdateCodes.listSignatureInvalid,
        'the signature by the trusted key $id does not verify',
      );
    }
    accepted = id as String;
  }
  if (accepted == null) {
    throw UpdateError(
      UpdateCodes.listSignatureInvalid,
      'no signature by a trusted key (key ids in the file: ${[for (final s in sigs)
        if (s is Map) s['key_id']].join(', ')})',
    );
  }
  final Object? body;
  try {
    body = jsonDecode(utf8.decode(payload));
  } on FormatException catch (e) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      'payload is not JSON: ${e.message}',
    );
  }
  final l = _Reader(body, 'payload', note);
  l.known(const [
    'format', 'platform', 'package', 'sequence', 'signed_at', //
    'expires_at', 'channels',
  ]);
  final format = l.string('format');
  final platform = l.string('platform');
  final package = l.string('package');
  if (format != releaseListFormat) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      'format "$format": expected $releaseListFormat',
    );
  }
  if (platform != 'android' || package != releasePackage) {
    throw UpdateError(
      UpdateCodes.listWrongApp,
      'the list is for $platform $package, not android $releasePackage',
    );
  }
  final sequence = l.positiveInt('sequence');
  final signedAt = l.time('signed_at');
  final expiresAt = l.time('expires_at');
  if (!expiresAt.isAfter(signedAt)) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      'expires_at is not after signed_at',
    );
  }
  final ch = l.object('channels');
  ch.known(const [updateChannelStable, updateChannelBeta]);
  final stable = ch.nullableObject(updateChannelStable);
  final beta = ch.nullableObject(updateChannelBeta);
  if (stable == null && beta == null) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      'channels: both stable and beta are empty',
    );
  }
  final list = ReleaseList(
    sequence: sequence,
    signedAt: signedAt,
    expiresAt: expiresAt,
    stable: stable == null ? null : _entry(stable),
    beta: beta == null ? null : _entry(beta),
    keyId: accepted,
  );
  if (!now.isBefore(expiresAt)) {
    throw UpdateError(
      UpdateCodes.listExpired,
      'the version list expired at ${expiresAt.toIso8601String()} (now ${now.toUtc().toIso8601String()})',
    );
  }
  if (sequence < minSequence) {
    throw UpdateError(
      UpdateCodes.listRollback,
      'the version list $sequence is older than $minSequence already accepted',
    );
  }
  return list;
}

ReleaseEntry _entry(_Reader e) {
  e.known(const [
    'version', 'version_code', 'published', 'url', 'size_bytes', 'sha256', //
    'signing_cert_sha256', 'abis', 'notes',
  ]);
  final version = e.string('version');
  if (!_versionRe.hasMatch(version)) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      '${e.path}.version "$version": expected 1.2.3',
    );
  }
  final published = e.string('published');
  final day = _dateRe.hasMatch(published)
      ? DateTime.tryParse('${published}T00:00:00Z')
      : null;
  if (day == null || day.toIso8601String().substring(0, 10) != published) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      '${e.path}.published "$published": expected YYYY-MM-DD',
    );
  }
  final cert = e.string('signing_cert_sha256');
  if (!_hex64Re.hasMatch(cert)) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      '${e.path}.signing_cert_sha256: expected 64 lowercase hex digits',
    );
  }
  final main = _file(e);
  Map<String, ReleaseFile>? abis;
  if (e.has('abis')) {
    final a = e.object('abis');
    if (a.keys.isEmpty) {
      throw UpdateError(UpdateCodes.listInvalid, '${e.path}.abis is empty');
    }
    abis = {};
    var mainListed = false;
    for (final abi in a.keys) {
      if (!knownAbis.contains(abi)) {
        throw UpdateError(
          UpdateCodes.listInvalid,
          '${e.path}.abis.$abi: unknown ABI',
        );
      }
      final r = a.object(abi);
      r.known(const ['url', 'size_bytes', 'sha256']);
      final f = _file(r);
      abis[abi] = f;
      mainListed =
          mainListed ||
          (f.url == main.url &&
              f.sizeBytes == main.sizeBytes &&
              f.sha256 == main.sha256);
    }
    if (!mainListed) {
      throw UpdateError(
        UpdateCodes.listInvalid,
        '${e.path}.abis: the main file is not one of the per-ABI files',
      );
    }
  }
  return ReleaseEntry(
    version: version,
    versionCode: e.positiveInt('version_code'),
    published: day,
    main: main,
    signingCertSha256: cert,
    abis: abis,
    notes: _notes(e),
  );
}

/// Заметки выпуска: объект «код языка (две строчные буквы) → непустой текст». Поля нет — null. Неверные заметки (их
/// пишет releasesign по тем же правилам, так быть не должно) — не отказ списка, а null со строкой в журнале: из-за
/// текста описания обновление не должно пропасть.
Map<String, String>? _notes(_Reader e) {
  if (!e.has('notes')) return null;
  final raw = e.raw('notes');
  String? problem;
  final out = <String, String>{};
  if (raw is! Map<String, Object?> || raw.isEmpty) {
    problem = 'not a non-empty object';
  } else {
    for (final MapEntry(key: lang, value: text) in raw.entries) {
      if (!_notesLangRe.hasMatch(lang)) {
        problem = 'language "$lang" is not a two-letter code';
      } else if (text is! String || text.trim().isEmpty) {
        problem = '$lang is not a non-empty text';
      } else {
        out[lang] = text;
        continue;
      }
      break;
    }
  }
  if (problem != null) {
    e.note('version list: ${e.path}.notes are ignored: $problem');
    return null;
  }
  return out;
}

ReleaseFile _file(_Reader r) {
  final url = r.string('url');
  final uri = Uri.tryParse(url);
  if (!url.startsWith('$releaseDownloadOrigin/') ||
      !url.endsWith('.apk') ||
      uri == null) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      '${r.path}.url: expected $releaseDownloadOrigin/….apk',
    );
  }
  final sha = r.string('sha256');
  if (!_hex64Re.hasMatch(sha)) {
    throw UpdateError(
      UpdateCodes.listInvalid,
      '${r.path}.sha256: expected 64 lowercase hex digits',
    );
  }
  return ReleaseFile(
    url: uri,
    sizeBytes: r.positiveInt('size_bytes'),
    sha256: sha,
  );
}

/// Поля JSON-объекта с путём для текста ошибки.
class _Reader {
  _Reader(Object? v, this.path, this._note)
    : _m = v is Map<String, Object?>
          ? v
          : throw UpdateError(
              UpdateCodes.listInvalid,
              '$path is not an object',
            );

  final Map<String, Object?> _m;
  final String path;
  final void Function(String) _note;

  Iterable<String> get keys => _m.keys;

  bool has(String k) => _m.containsKey(k);

  /// Значение поля как есть (поле есть — см. [has]).
  Object? raw(String k) => _m[k];

  /// Строка в журнал (см. [verifyReleaseList], `note`).
  void note(String m) => _note(m);

  /// Незнакомые поля — строкой в журнале, не отказом (см. [verifyReleaseList]).
  void known(List<String> fields) {
    for (final k in _m.keys) {
      if (!fields.contains(k)) {
        _note('version list: unknown field $path.$k is ignored');
      }
    }
  }

  Object? _get(String k) {
    if (!_m.containsKey(k)) {
      throw UpdateError(UpdateCodes.listInvalid, '$path.$k is missing');
    }
    return _m[k];
  }

  String string(String k) => switch (_get(k)) {
    final String s => s,
    _ => throw UpdateError(UpdateCodes.listInvalid, '$path.$k is not a string'),
  };

  int positiveInt(String k) => switch (_get(k)) {
    final int v when v > 0 => v,
    _ => throw UpdateError(
      UpdateCodes.listInvalid,
      '$path.$k: expected a positive integer',
    ),
  };

  DateTime time(String k) {
    final s = string(k);
    final t = DateTime.tryParse(s);
    if (t == null || !t.isUtc) {
      throw UpdateError(
        UpdateCodes.listInvalid,
        '$path.$k "$s": expected an RFC 3339 time in UTC',
      );
    }
    return t;
  }

  _Reader object(String k) => _Reader(_get(k), '$path.$k', _note);

  _Reader? nullableObject(String k) {
    final v = _get(k);
    return v == null ? null : _Reader(v, '$path.$k', _note);
  }
}

/// Выпуск для канала: `stable` — stable; `beta` — тот из двух каналов, у кого `version_code` больше (бета старше
/// стабильного — стабильный, docs/16). Выпуска нет — null.
ReleaseEntry? releaseFor(ReleaseList l, String channel) {
  if (channel == updateChannelStable) return l.stable;
  final s = l.stable;
  final b = l.beta;
  if (s == null) return b;
  if (b == null) return s;
  return b.versionCode > s.versionCode ? b : s;
}

/// Выбранный файл: какой ABI и почему.
class ChosenFile {
  const ChosenFile(this.file, this.abi);

  final ReleaseFile file;

  /// ABI файла; null — главный файл списка без `abis`.
  final String? abi;
}

/// Файл для устройства: первый ABI из [deviceAbis] (порядок `Build.SUPPORTED_ABIS` — лучший первым), который есть в
/// `abis`; `abis` нет — главный файл (это пишет в журнал вызывающий). Нет ни одного ABI устройства — [UpdateError]
/// `update_abi_unavailable`, а не «чужой» APK.
ChosenFile fileFor(ReleaseEntry e, List<String> deviceAbis) {
  final abis = e.abis;
  if (abis == null) return ChosenFile(e.main, null);
  for (final abi in deviceAbis) {
    final f = abis[abi];
    if (f != null) return ChosenFile(f, abi);
  }
  throw UpdateError(
    UpdateCodes.abiUnavailable,
    'release ${e.version} (${e.versionCode}) has files for ${abis.keys.join(', ')}; the device supports ${deviceAbis.join(', ')}',
  );
}
