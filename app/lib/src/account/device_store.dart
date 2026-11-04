import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:tayra_api/tayra_api.dart';

/// Устройство `app` этого телефона: номер, имя и адрес ленты native-v1 (в адресе — токен устройства). Хранится в
/// Keystore (flutter_secure_storage) процесса интерфейса, пока VPN-служба не получает ленту сама (Ф1-1:
/// docs/03-storage-and-secrets.md). Адрес в журнал не пишется.
///
/// [wgPublicKey] и [wgProtocol] — открытый ключ WireGuard/AmneziaWG, который панель приняла для этого устройства
/// (`PUT /v1/devices/{id}/wg-key`); приватный ключ — только в службе :vpn. null — ключ этому устройству ещё не
/// отправлялся: первая отправка создаёт новую пару (у каждого устройства — своя).
/// Адрес ленты нашего приложения — всегда `format=native-v1`: другой формат (sing-box и т. п.) приложение не понимает.
/// Панель до 30.10.2026 отвечала на «Продолжить на нём» (`POST /v1/devices/{id}/app-token`) адресом с `format=sing-box`,
/// и такая запись осталась у приложений, которые тогда продолжили на прежнем устройстве: лента не разбиралась
/// (feed_schema_unsupported). Явная замена формата, о которой пишет журнал ([AppDeviceRecord.configUrlFixed]).
Uri nativeConfigUrl(Uri u) {
  if (u.queryParameters['format'] == nativeFeedFormat) return u;
  return u.replace(
    queryParameters: {...u.queryParameters, 'format': nativeFeedFormat},
  );
}

/// Формат ленты собственного клиента (VPN-system docs/19).
const nativeFeedFormat = 'native-v1';

class AppDeviceRecord {
  AppDeviceRecord({
    required this.id,
    required this.name,
    required Uri configUrl,
    this.wgPublicKey,
    this.wgProtocol,
    this.modelNamePending = false,
  }) : configUrl = nativeConfigUrl(configUrl),
       configUrlFixed = nativeConfigUrl(configUrl) != configUrl;

  factory AppDeviceRecord.fromJson(JsonReader r) => AppDeviceRecord(
    id: r.integer('id'),
    name: r.string('name'),
    configUrl: Uri.parse(r.string('config_url')),
    wgPublicKey: r.optString('wg_public_key'),
    wgProtocol: r.optString('wg_protocol'),
    // Записи до 02.11.2026 поля не имеют: имя устройства не ждёт замены.
    modelNamePending: r.optBool('model_name_pending') ?? false,
  );

  final int id;
  final String name;
  final Uri configUrl;

  /// Адрес ленты пришёл (от панели или из сохранённой записи) не с `format=native-v1` и заменён ([nativeConfigUrl]):
  /// вызывающий пишет это в журнал.
  final bool configUrlFixed;
  final String? wgPublicKey;
  final String? wgProtocol;

  /// Имя устройства пришло из упаковки входа через бота (бот модели компьютера не знает) и при следующем обновлении с
  /// панелью меняется на модель этого компьютера (Windows, [PlatformFeatures.botDeviceModelName]; решение 02.11.2026).
  final bool modelNamePending;

  AppDeviceRecord withWgKey(String publicKey, String protocol) =>
      AppDeviceRecord(
        id: id,
        name: name,
        configUrl: configUrl,
        wgPublicKey: publicKey,
        wgProtocol: protocol,
        modelNamePending: modelNamePending,
      );

  /// Та же запись с именем [newName]; замена имени больше не ждётся.
  AppDeviceRecord renamed(String newName) => AppDeviceRecord(
    id: id,
    name: newName,
    configUrl: configUrl,
    wgPublicKey: wgPublicKey,
    wgProtocol: wgProtocol,
  );

  /// Та же запись, имя которой ждёт замены на модель ([modelNamePending]).
  AppDeviceRecord withModelNamePending() => AppDeviceRecord(
    id: id,
    name: name,
    configUrl: configUrl,
    wgPublicKey: wgPublicKey,
    wgProtocol: wgProtocol,
    modelNamePending: true,
  );

  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'config_url': configUrl.toString(),
    'wg_public_key': ?wgPublicKey,
    'wg_protocol': ?wgProtocol,
    if (modelNamePending) 'model_name_pending': true,
  };

  @override
  String toString() => 'AppDeviceRecord($id)';
}

abstract interface class DeviceStore {
  Future<AppDeviceRecord?> read();
  Future<void> write(AppDeviceRecord record);
  Future<void> delete();
}

class SecureDeviceStore implements DeviceStore {
  SecureDeviceStore([FlutterSecureStorage? storage])
    : _storage = storage ?? const FlutterSecureStorage();

  final FlutterSecureStorage _storage;
  static const _key = 'app_device';

  /// Запись испорчена — [FormatException]: вызывающий пишет её в журнал и удаляет (устройство привязывается заново).
  @override
  Future<AppDeviceRecord?> read() async {
    final raw = await _storage.read(key: _key);
    if (raw == null) return null;
    return AppDeviceRecord.fromJson(
      JsonReader.of(jsonDecode(raw), 'app_device'),
    );
  }

  @override
  Future<void> write(AppDeviceRecord record) =>
      _storage.write(key: _key, value: jsonEncode(record.toJson()));

  @override
  Future<void> delete() => _storage.delete(key: _key);
}

/// Устройство в памяти — для тестов.
class MemoryDeviceStore implements DeviceStore {
  MemoryDeviceStore([this.record]);

  AppDeviceRecord? record;

  @override
  Future<AppDeviceRecord?> read() async => record;

  @override
  Future<void> write(AppDeviceRecord r) async => record = r;

  @override
  Future<void> delete() async => record = null;
}
