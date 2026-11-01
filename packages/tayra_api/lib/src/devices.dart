// Устройства, места и настройки устройств — схемы OpenAPI VPN-system (Device, DeviceList, AddedDevice,
// AppTokenRotated, Servers, Country, ServerCity, ServerSpeed, ChangedList, SettingSpecs, SettingsChange).

import 'account.dart';
import 'json_reader.dart';

/// Место выхода устройства (`ExitPlace`); null у устройства — «Авто».
class ExitPlace {
  ExitPlace({
    required this.country,
    required this.city,
    required this.cityLocal,
    required this.available,
  });

  factory ExitPlace.fromJson(JsonReader r) => ExitPlace(
    country: r.string('country'),
    city: r.optString('city'),
    cityLocal: r.optStringMap('city_local') ?? const {},
    available: r.boolean('available'),
  );

  final String country;

  /// null или пусто — вся страна.
  final String? city;
  final Map<String, String> cityLocal;

  /// Место сейчас доступно (есть рабочие ноды).
  final bool available;

  /// Город на языке [lang]; перевода нет — английское название (VPN-system docs/02, «Город ноды»).
  String? cityFor(String lang) =>
      city == null || city!.isEmpty ? null : cityLocal[lang] ?? city;
}

/// Устройство аккаунта (`Device`). Настройки — ключ → значение (строка, логическое или список строк).
class Device {
  Device({
    required this.id,
    required this.name,
    required this.type,
    this.wgProtocol,
    this.clientPlatform,
    required this.settings,
    required this.exit,
    required this.overLimit,
    required this.lastSeenAt,
    required this.createdAt,
  });

  factory Device.fromJson(JsonReader r) {
    final s = r.object('settings');
    return Device(
      id: r.integer('id'),
      name: r.string('name'),
      type: r.string('type'),
      wgProtocol: r.optString('wg_protocol'),
      clientPlatform: r.optString('client_platform'),
      settings: {for (final k in s.keys) k: s.value(k)},
      exit: r.has('exit') ? ExitPlace.fromJson(r.object('exit')) : null,
      overLimit: r.boolean('over_limit'),
      lastSeenAt: r.optDateTime('last_seen_at'),
      createdAt: r.dateTime('created_at'),
    );
  }

  final int id;
  final String name;

  /// `app`, `subscription`, `router`, `wireguard`.
  final String type;

  /// `wireguard` или `amneziawg` — у устройств WireGuard (`router`, `wireguard`); у остальных поля нет (null).
  final String? wgProtocol;

  /// Система устройства (`client_platform`, с 29.10.2026): id каталога клиентов — `android`, `ios`, `windows`, `macos`,
  /// `android_tv`, `tvos`. null — не указана (прежние устройства, ссылки из админки и бота, роутеры, WireGuard).
  final String? clientPlatform;
  final Map<String, Object?> settings;
  final ExitPlace? exit;
  final bool overLimit;
  final DateTime? lastSeenAt;
  final DateTime createdAt;

  static const typeApp = 'app';
  static const typeSubscription = 'subscription';
  static const typeRouter = 'router';
  static const typeWireguard = 'wireguard';

  /// То же устройство с новым именем ([name]) или настройками ([settings]) — ответ панели на изменение.
  Device copyWith({String? name, Map<String, Object?>? settings}) => Device(
    id: id,
    name: name ?? this.name,
    type: type,
    wgProtocol: wgProtocol,
    clientPlatform: clientPlatform,
    settings: settings ?? this.settings,
    exit: exit,
    overLimit: overLimit,
    lastSeenAt: lastSeenAt,
    createdAt: createdAt,
  );

  @override
  String toString() => 'Device($id, $type)';
}

/// Состояние аккаунта в списке устройств (`Account`).
class AccountState {
  AccountState({
    required this.status,
    required this.vpnBlocked,
    required this.paid,
  });

  factory AccountState.fromJson(JsonReader r) => AccountState(
    status: r.string('status'),
    vpnBlocked: r.boolean('vpn_blocked'),
    paid: r.boolean('paid'),
  );

  final String status;
  final bool vpnBlocked;
  final bool paid;
}

/// `GET /v1/devices`.
class DeviceList {
  DeviceList({required this.account, required this.devices});

  factory DeviceList.fromJson(JsonReader r) => DeviceList(
    account: AccountState.fromJson(r.object('account')),
    devices: r.objects('devices', Device.fromJson),
  );

  final AccountState account;
  final List<Device> devices;
}

/// Добавленное устройство приложения (`AddedDevice`); токен показывается один раз.
class AddedAppDevice {
  AddedAppDevice({
    required this.device,
    required this.token,
    required this.configUrl,
    required this.reused,
  });

  factory AddedAppDevice.fromJson(JsonReader r) => AddedAppDevice(
    device: Device.fromJson(r.object('device')),
    token: r.string('token'),
    configUrl: Uri.parse(r.string('config_url')),
    reused: r.optBool('reused'),
  );

  final Device device;
  final String token;

  /// Адрес ленты native-v1 этого устройства (с токеном — в журнал не пишется).
  final Uri configUrl;

  /// `true` — панель узнала этот телефон (заголовок `Tayra-Device-Id`) и вернула прежнее устройство с новым токеном и
  /// ключами (ответ 200, место в лимите не потрачено); `false` — новое устройство (201); null — панель поля не прислала
  /// (до 27.10.2026): вызывающий пишет это в журнал.
  final bool? reused;

  int get deviceId => device.id;
  String get name => device.name;

  @override
  String toString() => 'AddedAppDevice($deviceId)';
}

/// Новый токен своего устройства `app` (`AppTokenRotated`): прежний сразу отвечает 404.
class AppTokenRotated {
  AppTokenRotated({
    required this.deviceId,
    required this.token,
    required this.configUrl,
    required this.keysRotated,
  });

  factory AppTokenRotated.fromJson(JsonReader r) => AppTokenRotated(
    deviceId: r.integer('device_id'),
    token: r.string('token'),
    configUrl: Uri.parse(r.string('config_url')),
    keysRotated: r.boolean('keys_rotated'),
  );

  final int deviceId;
  final String token;
  final Uri configUrl;
  final bool keysRotated;

  @override
  String toString() => 'AppTokenRotated($deviceId)';
}

/// Итог отметки установки (`POST /v1/devices/{id}/install-mark`, схема `AppInstallMark`; VPN-system docs/04, «Тот же
/// телефон — то же устройство»). При [reusedResult] — прежнее устройство этого телефона: [device], новый [token] и
/// [configUrl], удалённое устройство упаковки — [replacedDeviceId].
class InstallMark {
  InstallMark({
    required this.result,
    required this.deviceId,
    this.replacedDeviceId,
    this.device,
    this.token,
    this.configUrl,
  });

  factory InstallMark.fromJson(JsonReader r) {
    final result = r.string('result');
    final reused = r.boolean('reused');
    if (reused != (result == reusedResult)) {
      throw FormatException(
        'install mark: result "$result" with reused $reused',
      );
    }
    return InstallMark(
      result: result,
      deviceId: r.integer('device_id'),
      replacedDeviceId: reused ? r.integer('replaced_device_id') : null,
      device: reused ? Device.fromJson(r.object('device')) : null,
      token: reused ? r.string('token') : null,
      configUrl: reused ? Uri.parse(r.string('config_url')) : null,
    );
  }

  /// Отметка записана.
  static const markedResult = 'marked';

  /// У устройства уже эта отметка.
  static const unchangedResult = 'unchanged';

  /// У устройства отметка другой установки — не менялась.
  static const otherInstallResult = 'other_install';

  /// Отметка этой установки уже у другого устройства аккаунта — дубликаты не сливаются.
  static const duplicateResult = 'duplicate';

  /// Устройство упаковки бота уступило место прежнему устройству этого телефона.
  static const reusedResult = 'reused';

  /// [markedResult], [unchangedResult], [otherInstallResult], [duplicateResult], [reusedResult] или незнакомое
  /// (вызывающий пишет его в журнал как есть).
  final String result;

  /// Устройство, на котором приложение продолжает (при [reusedResult] — прежнее).
  final int deviceId;
  final int? replacedDeviceId;
  final Device? device;

  /// Новый токен прежнего устройства — в журнал не пишется.
  final String? token;
  final Uri? configUrl;

  bool get reused => result == reusedResult;

  @override
  String toString() => 'InstallMark($result, $deviceId)';
}

/// Ключ WireGuard/AmneziaWG приложения принят (`PUT /v1/devices/{id}/wg-key`, схема `AppWGKey`). Вход и пир
/// (`endpoint`, `peer`) приходят и в ленте native-v1 — приложение берёт их оттуда, здесь они не разбираются.
class AppWgKey {
  AppWgKey({
    required this.deviceId,
    required this.wgProtocol,
    required this.gatewayChanged,
  });

  factory AppWgKey.fromJson(JsonReader r) => AppWgKey(
    deviceId: r.integer('device_id'),
    wgProtocol: r.string('wg_protocol'),
    gatewayChanged: r.boolean('gateway_changed'),
  );

  final int deviceId;

  /// `amneziawg` или `wireguard`.
  final String wgProtocol;

  /// Прежний вход не годился (выключен, неисправен, другой протокол) — выбран другой.
  final bool gatewayChanged;

  @override
  String toString() => 'AppWgKey($deviceId, $wgProtocol)';
}

/// Обычная скорость нод города (`ServerSpeed`): медиана замеров сервера за 7 дней — не скорость клиента.
class ServerSpeed {
  ServerSpeed({
    required this.downMbps,
    required this.upMbps,
    required this.measuredAt,
    required this.samples,
  });

  factory ServerSpeed.fromJson(JsonReader r) => ServerSpeed(
    downMbps: r.integer('down_mbps'),
    upMbps: r.optInt('up_mbps'),
    measuredAt: r.dateTime('measured_at'),
    samples: r.integer('samples'),
  );

  final int downMbps;
  final int? upMbps;
  final DateTime measuredAt;
  final int samples;
}

/// Город выхода (`ServerCity`).
class ServerCity {
  ServerCity({
    required this.city,
    required this.cityLocal,
    required this.busy,
    required this.speed,
    required this.protocols,
  });

  factory ServerCity.fromJson(JsonReader r) => ServerCity(
    city: r.string('city'),
    cityLocal: r.optStringMap('city_local') ?? const {},
    busy: r.boolean('busy'),
    speed: r.has('speed') ? ServerSpeed.fromJson(r.object('speed')) : null,
    protocols: r.optStrings('protocols') ?? const [],
  );

  /// По-английски; `""` — ноды страны без города (выбрать можно только страну).
  final String city;
  final Map<String, String> cityLocal;

  /// Перегружены все ноды города — выбрать заново нельзя.
  final bool busy;

  /// null — замеров за неделю нет (интерфейс ничего не пишет).
  final ServerSpeed? speed;

  /// Профили native-v1 нод города по порядку показа; незнакомые интерфейс пропускает.
  final List<String> protocols;

  /// Город на языке [lang]; перевода нет — английское название (VPN-system docs/02, «Город ноды»).
  String cityFor(String lang) => cityLocal[lang] ?? city;
}

/// Страна выхода (`Country`).
class ServerCountry {
  ServerCountry({
    required this.country,
    required this.available,
    required this.locked,
    required this.cities,
  });

  factory ServerCountry.fromJson(JsonReader r) => ServerCountry(
    country: r.string('country'),
    available: r.boolean('available'),
    locked: r.optString('locked'),
    cities: r.objects('cities', ServerCity.fromJson),
  );

  final String country;
  final bool available;

  /// Почему недоступна: `paid_only` или незнакомое; null — доступна.
  final String? locked;
  final List<ServerCity> cities;

  static const lockedPaidOnly = 'paid_only';
}

/// Страны и города выхода (`GET /v1/servers`) в порядке ленты того же запроса.
class Servers {
  Servers({
    required this.status,
    required this.vpnBlocked,
    required this.paid,
    required this.canChooseServer,
    required this.placeOrder,
    required this.countries,
    this.placeOrderHeader,
  });

  factory Servers.fromJson(JsonReader r, {String? placeOrderHeader}) => Servers(
    status: r.string('status'),
    vpnBlocked: r.boolean('vpn_blocked'),
    paid: r.boolean('paid'),
    canChooseServer: r.boolean('can_choose_server'),
    placeOrder: r.object('place_order').string('rule'),
    countries: r.objects('countries', ServerCountry.fromJson),
    placeOrderHeader: placeOrderHeader,
  );

  final String status;
  final bool vpnBlocked;
  final bool paid;

  /// Можно ли выбирать место вручную (платная подписка); иначе — только «Авто».
  final bool canChooseServer;

  /// `nearest`, `panel`, `none`.
  final String placeOrder;
  final List<ServerCountry> countries;

  /// Заголовок `Place-Order` (точка и причина порядка) — для журнала.
  final String? placeOrderHeader;
}

/// Что изменилось при смене места (`Changed`).
class ExitChanged {
  ExitChanged({required this.id, required this.country, required this.city});

  factory ExitChanged.fromJson(JsonReader r) {
    final exit = r.optObject('exit');
    return ExitChanged(
      id: r.integer('id'),
      country: exit?.string('country'),
      city: exit?.optString('city'),
    );
  }

  final int id;

  /// null — «Авто».
  final String? country;
  final String? city;
}

/// Описание настроек устройств (`GET /v1/settings`).
class SettingSpecs {
  SettingSpecs({required this.lang, required this.settings});

  factory SettingSpecs.fromJson(JsonReader r) => SettingSpecs(
    lang: r.string('lang'),
    settings: r.objects('settings', SettingSpec.fromJson),
  );

  final String lang;
  final List<SettingSpec> settings;

  /// Настройки для типа устройства [type] в порядке ответа.
  List<SettingSpec> forType(String type) => [
    for (final s in settings)
      if (s.deviceTypes.contains(type)) s,
  ];
}

/// Итог изменения настроек устройства (`SettingsChange`).
class DeviceSettingsChange {
  DeviceSettingsChange({
    required this.settings,
    required this.switchedOff,
    required this.removed,
    required this.configUpdateRequired,
  });

  factory DeviceSettingsChange.fromJson(JsonReader r) {
    final s = r.object('settings');
    final removed = r.object('removed');
    return DeviceSettingsChange(
      settings: {for (final k in s.keys) k: s.value(k)},
      switchedOff: r.strings('switched_off'),
      removed: {for (final k in removed.keys) k: removed.strings(k)},
      configUpdateRequired: r.boolean('config_update_required'),
    );
  }

  /// Все настройки устройства после изменения.
  final Map<String, Object?> settings;

  /// Что выключилось само — несовместимо с включённой настройкой.
  final List<String> switchedOff;

  /// Записи, которые ушли из несовместимого списка сами (список → записи).
  final Map<String, List<String>> removed;
  final bool configUpdateRequired;
}
