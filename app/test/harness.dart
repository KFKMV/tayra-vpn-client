// Обвязка тестов виджетов: панель-заглушка по образцам ответов (packages/tayra_api/test/fixtures, схемы OpenAPI
// VPN-system), платформа-заглушка и служба VPN-заглушка.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' show Color;

import 'package:flutter/services.dart' show PlatformException;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/account/account_controller.dart';
import 'package:tayra_vpn/src/account/api_route.dart';
import 'package:tayra_vpn/src/account/bootstrap.dart';
import 'package:tayra_vpn/src/account/device_store.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/config.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/reports/block_report_queue.dart';
import 'package:tayra_vpn/src/session_store.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';
import 'package:tayra_vpn/src/update/apk_check.dart';
import 'package:tayra_vpn/src/update/release_list.dart';
import 'package:tayra_vpn/src/update/update_config.dart';
import 'package:tayra_vpn/src/update/update_controller.dart';
import 'package:tayra_vpn/src/update/update_platform.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

String fixture(String name) =>
    File('../packages/tayra_api/test/fixtures/$name.json').readAsStringSync();

String contract(String name) =>
    File('../contract/native-v1/$name.json').readAsStringSync();

/// Настоящая лента [name] (contract/native-v1), увеличенная до [nodes] нод по [endpoints] входов (входы образца — с
/// новыми id, ноды — с новыми именами): так проверяется разбор большой ленты вне UI-изолята.
Uint8List bigContract({
  String name = 'native-v1-app-awg-peer',
  int nodes = 40,
  int endpoints = 10,
}) {
  final j = jsonDecode(contract(name)) as Map<String, Object?>;
  final src = (j['nodes']! as List).cast<Map<String, Object?>>();
  final eps = [for (final n in src) ...(n['endpoints']! as List)];
  Map<String, Object?> copy(Object? v) =>
      jsonDecode(jsonEncode(v)) as Map<String, Object?>;
  j['nodes'] = [
    for (var i = 0; i < nodes; i++)
      {
        ...copy(src[i % src.length]),
        'name': 'node-$i',
        'endpoints': [
          for (var e = 0; e < endpoints; e++)
            {...copy(eps[e % eps.length]), 'id': 'ep-$e'},
        ],
      },
  ];
  return Uint8List.fromList(utf8.encode(jsonEncode(j)));
}

http.Response reply(
  int status,
  String body, {
  Map<String, String> headers = const {},
}) => http.Response.bytes(
  utf8.encode(body),
  status,
  headers: {'content-type': 'application/json', ...headers},
);

/// Ответ-ошибка панели.
http.Response apiError(
  int status,
  String code, [
  Map<String, Object?> params = const {},
]) => reply(
  status,
  jsonEncode({
    'error': code.replaceAll('_', ' '),
    'code': code,
    if (params.isNotEmpty) 'params': params,
  }),
);

/// Панель-заглушка: «МЕТОД путь» → ответ; запросы — в [seen].
class FakePanel {
  FakePanel() {
    on('GET /v1/config', 200, fixture('config'));
    on('GET /v1/me', 200, fixture('me'));
    on('GET /v1/subscription', 200, fixture('subscription_active'));
    on('GET /v1/devices', 200, fixture('devices'));
    on('GET /v1/servers', 200, fixture('servers'));
    on('GET /v1/settings', 200, fixture('setting_specs'));
    on('GET /v1/plans', 200, fixture('plans'));
    on('POST /v1/me/handoff', 200, fixture('handoff'));
    on('POST /v1/auth/logout', 204, '');
    on('POST /v1/auth/email/start', 202, '{"request": "r1"}');
    on(
      'POST /v1/auth/email/verify',
      200,
      '{"token": "t1", "user_id": 7, "expires_at": "2026-11-23T10:00:00Z"}',
    );
    // Лента ждёт ключа AmneziaWG (device_key_required), после PUT wg-key — с пиром AmneziaWG и новым ETag.
    routes['GET /sub/devtok11'] = (_) => wgKeys.isEmpty
        ? reply(
            200,
            contract('native-v1-app-trojan-pinned'),
            headers: {'etag': '"e1"'},
          )
        : reply(
            200,
            contract('native-v1-app-awg-peer'),
            headers: {'etag': '"e2"'},
          );
    routes['GET /sub/devtok21'] = routes['GET /sub/devtok11']!;
    for (final id in [11, 21]) {
      routes['PUT /v1/devices/$id/wg-key'] = (req) {
        wgKeys.add(jsonDecode(req.body) as Map<String, Object?>);
        return reply(200, fixture('app_wg_key'));
      };
      // Отметка установки: по умолчанию — записана (устройство этого телефона на панели одно).
      routes['POST /v1/devices/$id/install-mark'] = (_) =>
          reply(200, '{"device_id": $id, "result": "marked", "reused": false}');
    }
  }

  /// Тела принятых PUT /v1/devices/{id}/wg-key.
  final wgKeys = <Map<String, Object?>>[];

  final routes = <String, http.Response Function(http.Request req)>{};
  final seen = <http.Request>[];

  /// Ответ маршрута ждёт этого Future (запрос «в пути»: так проверяются индикаторы ожидания).
  final holds = <String, Future<void>>{};

  /// Хосты, которые «не отвечают» (отказ соединения): так проверяется перебор адресов. [reachable] — если задан,
  /// решает сам (например, «доступен, только когда VPN подключён»).
  final down = <String>{};
  bool Function(Uri url)? reachable;

  void on(String route, int status, String body) =>
      routes[route] = (_) => reply(status, body);

  http.Client client() => MockClient((req) async {
    seen.add(req);
    final ok = reachable?.call(req.url) ?? !down.contains(req.url.host);
    if (!ok) throw http.ClientException('Connection refused', req.url);
    final hold = holds['${req.method} ${req.url.path}'];
    if (hold != null) await hold;
    final f = routes['${req.method} ${req.url.path}'];
    return f == null ? http.Response('not found', 404) : f(req);
  });

  List<http.Request> requests(String route) => [
    for (final r in seen)
      if ('${r.method} ${r.url.path}' == route) r,
  ];

  Map<String, Object?> lastBody(String route) =>
      jsonDecode(requests(route).last.body) as Map<String, Object?>;
}

/// Платформа-заглушка: что открыто, чем поделились; ссылки App Link подаёт тест.
class FakePlatform implements PlatformBridge {
  /// Что есть у платформы: по умолчанию — Android; тесты Windows ставят [PlatformFeatures.windows].
  @override
  PlatformFeatures features = PlatformFeatures.android;

  /// Установленные приложения: обычное, обновлённое системное (как обычное), системное и без значка.
  List<InstalledApp> apps = [
    InstalledApp(
      packageName: 'org.telegram.messenger',
      label: 'Telegram',
      system: false,
      launcher: true,
    ),
    InstalledApp(
      packageName: 'com.android.chrome',
      label: 'Chrome',
      system: false,
      launcher: true,
    ),
    InstalledApp(
      packageName: 'com.android.settings',
      label: 'Settings',
      system: true,
      launcher: true,
    ),
    InstalledApp(
      packageName: 'com.example.service',
      label: 'Sync service',
      system: false,
      launcher: false,
    ),
  ];

  /// Отказ installedApps с этим кодом (null — список отдаётся).
  String? appsError;
  var appsCalls = 0;

  final opened = <Uri>[];
  final external = <Uri>[];

  /// Схемы, которые [openExternal] не открывает (нет приложения): `browser_unavailable`, как у настоящего моста.
  final noAppFor = <String>{};
  final shared = <String>[];
  final links = StreamController<String>.broadcast();
  String? launchLink;
  DeviceIdentity? identityValue = DeviceIdentity(
    deviceId: 'a1b2c3d4e5f60718',
    model: 'Google Pixel 8',
  );

  @override
  Future<DeviceIdentity> identity() async =>
      identityValue ??
      (throw PlatformCommandError('device_id_unavailable', 'no ANDROID_ID'));

  @override
  Future<String?> takeLaunchLink() async {
    final l = launchLink;
    launchLink = null;
    return l;
  }

  @override
  Stream<String> get appLinks => links.stream;

  @override
  Future<void> openInBrowser(Uri url) async => opened.add(url);

  /// Ответ моста кабинета ([openCabinetTab]): по умолчанию — TWA; `custom_tab` и `none` — запасные пути.
  CabinetOpened cabinetOpens = CabinetOpened(
    mode: 'twa',
    browser: 'com.android.chrome',
  );

  /// Адреса и цвета, открытые [openCabinetTab] (они же — в [opened], кроме ответа `none`: его открывает openInBrowser).
  final cabinetTabs = <(Uri, CabinetStyle)>[];

  @override
  Future<CabinetOpened> openCabinetTab(Uri url, CabinetStyle style) async {
    cabinetTabs.add((url, style));
    if (cabinetOpens.mode != 'none') opened.add(url);
    return cabinetOpens;
  }

  @override
  Future<void> openExternal(Uri url) async {
    if (noAppFor.contains(url.scheme)) {
      throw PlatformCommandError(
        'browser_unavailable',
        'no app to open ${url.scheme}://${url.host}',
      );
    }
    external.add(url);
  }

  @override
  Future<String?> shareTextFile(String name, String text) async {
    shared.add(text);
    return savedPath;
  }

  /// Ответ [shareTextFile]: путь сохранённого файла (как на Windows) или null (окно «Поделиться», Android).
  String? savedPath;

  @override
  Future<InstalledApps> installedApps() async {
    appsCalls++;
    final e = appsError;
    if (e != null) throw PlatformCommandError(e, 'no package manager');
    return InstalledApps(ownPackage: 'com.tayravpn.app', apps: apps);
  }

  @override
  Future<Uint8List?> appIcon(String packageName, int sizePx) async => null;

  /// Оптимизация батареи (null — Android не ответил: battery_settings_unavailable).
  BatteryStatus? battery = BatteryStatus(
    ignoringOptimizations: false,
    samsung: false,
    powerSaveMode: false,
  );

  /// Что «открывает» openBatterySettings (samsung_battery или app_details).
  String batteryOpens = 'app_details';

  /// Отказ системных настроек с этим кодом (null — открываются).
  String? settingsError;

  /// Открытые системные экраны: battery-request, battery-settings, vpn-settings.
  final systemScreens = <String>[];

  /// «Частный DNS» для «Проверки подключения»; null — отказ `private_dns_unavailable`.
  PrivateDnsStatus? privateDnsStatus = PrivateDnsStatus(mode: 'none');

  @override
  Future<PrivateDnsStatus> privateDns() async =>
      privateDnsStatus ??
      (throw PlatformCommandError('private_dns_unavailable', 'no network'));

  /// Проверка локальной сети; null — отказ `lan_check_unavailable`. Порты и срок последнего вызова — в [lanCalls].
  LanProbe? lan = LanProbe(
    outcome: 'no_answer',
    network: 'wifi',
    ports: ['80 closed after connect', '443 closed after connect'],
  );
  final lanCalls = <(List<int>, int)>[];

  @override
  Future<LanProbe> lanProbe(List<int> ports, int timeoutMs) async {
    lanCalls.add((ports, timeoutMs));
    return lan ??
        (throw PlatformCommandError('lan_check_unavailable', 'no network'));
  }

  @override
  Future<BatteryStatus> batteryStatus() async =>
      battery ??
      (throw PlatformCommandError(
        'battery_settings_unavailable',
        'no power manager',
      ));

  void _open(String what, String code) {
    final e = settingsError;
    if (e != null) throw PlatformCommandError(e, '$what did not open');
    systemScreens.add(what);
  }

  @override
  Future<void> requestIgnoreBatteryOptimizations() async =>
      _open('battery-request', 'battery_settings_unavailable');

  @override
  Future<String> openBatterySettings() async {
    _open('battery-settings', 'battery_settings_unavailable');
    return batteryOpens;
  }

  @override
  Future<void> openVpnSettings() async =>
      _open('vpn-settings', 'vpn_settings_unavailable');

  @override
  Future<Map<String, String>> countryNames(
    List<String> codes,
    String lang,
  ) async {
    const names = {
      'ru': {'DE': 'Германия', 'FI': 'Финляндия', 'US': 'США'},
      'en': {'DE': 'Germany', 'FI': 'Finland', 'US': 'United States'},
    };
    return {for (final c in codes) c: ?names[lang]?[c]};
  }
}

/// Пустое состояние службы с [state] (поля подбора — пустые).
VpnStatus vpnStatus(
  VpnStateKind state, {
  String? errorCode,
  ManualAction action = ManualAction.none,
  int? since,
  String? current,
  List<VpnVariant> variants = const [],
  bool revertible = false,
  VpnSwitch? lastSwitch,
  VpnSettingsApply? settingsApply,
  VpnBlocking? blocking,
  VpnBlockCheck? blockCheck,
  VpnHold? hold,
  bool handedOver = false,
}) => VpnStatus(
  state: state,
  errorCode: errorCode,
  action: action,
  connectedSinceMillis: since,
  serviceBound: true,
  current: current,
  variants: variants,
  protocolPinned: false,
  placePinned: false,
  revertible: revertible,
  lastSwitch: lastSwitch,
  settingsApply: settingsApply,
  blocking: blocking,
  blockCheck: blockCheck,
  hold: hold,
  handedOver: handedOver,
);

/// Служба VPN-заглушка. Лента — как у службы: источник от интерфейса, запрос по ETag к панели-заглушке через клиент
/// [api] (перебор адресов подписок — его), сохранённая лента [saved]. «Подключить» запоминает ленту, по которой служба
/// подключилась бы ([feedAtConnect]), и кончается отказом [connectCode] (по умолчанию — engine_not_built) или
/// подключением ([connects]); ключ WireGuard — пара по счёту ([keys]).
class FakeBridge implements VpnBridge {
  FakeBridge(this.controller);

  VpnController? controller;
  TayraApi? api;
  final calls = <String>[];
  FeedSource? source;
  Uint8List? saved;
  String? savedEtag;
  Uint8List? feedAtConnect;
  String connectCode = 'engine_not_built';

  /// true — «Подключить» кончается состоянием connected, а не отказом [connectCode].
  bool connects = false;

  /// Состояние после подключения ([connects]); по умолчанию — подключено без подробностей подбора.
  VpnStatus? connectedStatus;

  /// Журнал переключений службы.
  final switches = <VpnSwitch>[];

  /// Открытые ключи, выданные интерфейсу; rotate — следующий по счёту.
  final keys = <String>[];

  /// true — запрос ленты самой службы не доходит (сеть под туннелем недоступна приложению, полевой журнал 26.10.2026):
  /// refreshFeed отвечает `network`, а клиент API интерфейса до панели доходит.
  bool serviceFeedUnreachable = false;

  /// Ленты, переданные интерфейсом службе (handFeed).
  final handed = <Uint8List>[];

  /// Отказы «Подключить» в интерфейсе, записанные в журнал службы.
  final connectFailures = <String>[];

  FeedState get _state => FeedState(
    body: saved,
    etag: savedEtag,
    fromCache: false,
    viaReserve: api?.subEndpoints?.usingReserve ?? false,
  );

  /// true — разрешения VPN ещё нет: перед системным окном показывается пояснение (vpn_permission_intro.dart).
  bool permissionNeeded = false;

  @override
  Future<bool> requestPermission() async {
    calls.add('permission');
    permissionNeeded = false;
    return true;
  }

  @override
  Future<bool> vpnPermissionNeeded() async => permissionNeeded;

  @override
  Future<void> setFeedSource(FeedSource s) async {
    if (source?.deviceId != s.deviceId && source != null) {
      saved = null;
      savedEtag = null;
    }
    source = s;
  }

  @override
  Future<void> clearFeedSource() async {
    calls.add('clear-source');
    source = null;
    saved = null;
    savedEtag = null;
    controller?.onFeed(_state);
  }

  /// Не null — запрос ленты службы ждёт его (долгий запрос по ETag: адреса подписок не отвечают до тайм-аута).
  Completer<void>? refreshGate;

  @override
  Future<FeedState> refreshFeed() async {
    await refreshGate?.future;
    final src = source;
    if (src == null) {
      return FeedState(
        body: saved,
        fromCache: saved != null,
        errorCode: 'feed_source_missing',
        viaReserve: false,
      );
    }
    if (serviceFeedUnreachable) {
      return FeedState(
        body: saved,
        etag: savedEtag,
        fromCache: saved != null,
        errorCode: 'network',
        viaReserve: false,
      );
    }
    try {
      final r = await api!.fetchFeed(Uri.parse(src.configUrl), etag: savedEtag);
      if (r case FeedUpdated(:final body, :final etag)) {
        saved = body;
        savedEtag = etag;
      }
      return _state;
    } on ApiException catch (e) {
      return FeedState(
        body: saved,
        etag: savedEtag,
        fromCache: saved != null,
        errorCode: e.code,
        viaReserve: false,
      );
    }
  }

  @override
  Future<FeedState> feedState() async => _state;

  @override
  Future<FeedState> handFeed(Uint8List body, String? etag) async {
    calls.add('hand-feed');
    if (source == null) {
      return FeedState(
        body: saved,
        fromCache: saved != null,
        errorCode: 'feed_source_missing',
        viaReserve: false,
      );
    }
    handed.add(body);
    saved = body;
    savedEtag = etag;
    return _state;
  }

  @override
  Future<void> recordConnectFailure(String code) async =>
      connectFailures.add(code);

  @override
  Future<void> connect() async {
    calls.add('connect');
    feedAtConnect = saved;
    controller!.onStatus(
      connects
          ? (connectedStatus ?? vpnStatus(VpnStateKind.connected, since: 1))
          : vpnStatus(
              VpnStateKind.failed,
              errorCode: connectCode,
              action: ManualAction.updateApp,
            ),
    );
  }

  @override
  Future<void> disconnect() async => calls.add('disconnect');

  @override
  Future<void> probeAll() async => calls.add('probe-all');

  @override
  Future<void> revert() async => calls.add('revert');

  @override
  Future<List<VpnSwitch>> switchLog() async => switches;

  /// Журнал службы (файл службы в приложении).
  final serviceLines = <String>[];

  @override
  Future<List<String>> serviceLog(int retentionDays) async {
    serviceLogRetention.add(retentionDays);
    return serviceLines;
  }

  /// Срок, с которым интерфейс просил журнал службы (`log_retention_days`).
  final serviceLogRetention = <int>[];

  @override
  Future<String> wgPublicKey(bool rotate) async {
    calls.add(rotate ? 'wg-key rotate' : 'wg-key');
    if (rotate || keys.isEmpty) {
      keys.add(base64.encode(List.filled(32, keys.length + 1)));
    }
    return keys.last;
  }

  @override
  Future<VpnStatus> status() async => vpnStatus(VpnStateKind.disconnected);

  /// Настройки, переданные службе (по порядку).
  final serviceSettings = <ServiceSettings>[];

  @override
  Future<void> setServiceSettings(ServiceSettings settings) async =>
      serviceSettings.add(settings);

  /// Итоги проверок блокировки, ждущие отчёта (служба удаляет их после ackBlockReports).
  final pendingBlockReports = <VpnBlockReport>[];

  /// Подтверждённые интерфейсом итоги.
  final acked = <String>[];

  @override
  Future<List<VpnBlockReport>> blockReports() async =>
      List.of(pendingBlockReports);

  @override
  Future<void> ackBlockReports(List<String> reportIds) async {
    acked.addAll(reportIds);
    pendingBlockReports.removeWhere((r) => reportIds.contains(r.reportId));
  }

  /// Постоянная VPN глазами Android (null — служба не отвечает: vpn_service_unavailable).
  LeakProtection? leak = LeakProtection(alwaysOn: false, lockdown: false);

  @override
  Future<LeakProtection> leakProtection() async =>
      leak ??
      (throw PlatformException(
        code: 'vpn_service_unavailable',
        message: 'no reply',
      ));

  /// Движки сборки (как `Mobile.engines()`); null — служба не отвечает ([enginesError]).
  List<VpnEngine>? engineList = [
    VpnEngine(name: 'sing-box', version: 'v1.14.3', built: true),
    VpnEngine(name: 'xray', version: 'v1.260327.0', built: true),
    VpnEngine(name: 'amneziawg', version: 'v3.1.20260828', built: true),
  ];
  String enginesError = 'vpn_service_unavailable';

  @override
  Future<List<VpnEngine>> engines() async =>
      engineList ??
      (throw PlatformException(code: enginesError, message: 'no reply'));
}

class Harness {
  Harness(this.services, this.panel, this.platform, this.bridge);

  final AppServices services;
  final FakePanel panel;
  final FakePlatform platform;
  final FakeBridge bridge;
}

/// Устройство этого телефона из образца devices.json (id 11).
AppDeviceRecord deviceRecord() => AppDeviceRecord(
  id: 11,
  name: 'Google Pixel 8',
  configUrl: Uri.parse('https://sub.example.net/sub/devtok11?format=native-v1'),
);

Future<Harness> harness({
  String? token,
  AppDeviceRecord? device,
  Map<String, String> settings = const {'language': 'en'},
  FakePanel? panel,
  EndpointPool? endpoints,
  EndpointPool? subEndpoints,
  Uint8List? savedFeed,
  AppLog? log,
  UpdateController Function(LocalSettingsStore settings, AppLog log)? updates,
  BootstrapKeyStore? bootstrapKeys,
  DateTime Function()? bootstrapClock,
}) async {
  log ??= AppLog();
  final p = panel ?? FakePanel();
  final platform = FakePlatform();
  final bridge = FakeBridge(null)
    ..saved = savedFeed
    ..savedEtag = savedFeed == null ? null : '"e0"';
  final vpn = VpnController(bridge, log);
  bridge.controller = vpn;
  await vpn.start(listen: false);
  late final AppServices s;
  final update = UpdateNotice(log, build: 1);
  final api = TayraApi(
    endpoints:
        endpoints ?? EndpointPool.single(Uri.parse('https://app.example.net')),
    subEndpoints: subEndpoints,
    userAgent: 'TayraAndroid/0.1.0 (1)',
    timeout: const Duration(seconds: 5),
    sessionToken: () => s.sessionToken,
    httpClient: p.client(),
    onClientUpdate: update.report,
  );
  bridge.api = api;
  final config = AppConfig.parse(apiUrl: '', timeoutSeconds: '', log: log);
  final account = AccountController(
    api: api,
    log: log,
    devices: MemoryDeviceStore(device),
    feeds: vpn,
    platform: platform,
    wgKeys: vpn,
    fallbackCabinet: Uri.parse('https://app.example.net'),
    onSessionLost: () => s.sessionLost(),
    onDeviceReused: () => s.deviceReused(),
  );
  final store = await LocalSettingsStore.open(
    MemorySettingsBackend(settings),
    localSettingSpecs,
    log,
  );
  s = AppServices(
    log: log,
    config: config,
    settings: store,
    tokens: MemoryTokenStore(token),
    api: api,
    vpn: vpn,
    platform: platform,
    account: account,
    update: update,
    // По умолчанию — сборка без ключей списка версий: обновления выключены.
    updates: updates == null
        ? UpdateController(
            config: UpdateConfig(keys: const [], mirror: null),
            client: p.client(),
            timeout: const Duration(seconds: 5),
            userAgent: 'TayraAndroid/0.1.0 (1)',
            store: MemoryUpdateStore(),
            platform: FakeUpdatePlatform(Directory.systemTemp.path),
            settings: store,
            log: log,
            installedBuild: 1,
            vpnOn: () => false,
          )
        : updates(store, log),
    reports: BlockReportQueue(MemoryQueueStore(), log),
    route: ApiRoute(api: api, vpn: vpn, account: account, log: log),
    bootstrap: BootstrapKeys(
      bootstrapKeys ?? MemoryBootstrapKeyStore(),
      clock: bootstrapClock,
    ),
    sessionToken: token,
  );
  await account.start();
  // В приложении конфигурация грузится в фоне после первого кадра (main.dart); здесь — до экрана, как ждут тесты.
  await account.loadConfig();
  return Harness(s, p, platform, bridge);
}

/// Тестовый ключ списка версий: им подписаны векторы test/fixtures/release_list (releasesign; закрытый ключ в
/// репозиторий не кладётся).
const testReleaseKey = 'O1bzuEO06DVNpIVv54NfI6aK/OyrLA9T0aDcY92ZG7M=';

/// Второй тестовый ключ: им releasesign с `--notes-file` подписал notes.json (26.10.2026; закрытый ключ тоже не в
/// репозитории).
const testNotesKey = 'u2gUazuxVGv7QpkeZqJoqbxa3R6aiV7ld6j7e/NUVZk=';

/// SHA-256 «сертификата» векторов: sha256("test cert").
const testReleaseCert =
    '8ec0a2ba81d379b57931b11b8d88a4ed0ed86f07bf43008160388f6a6bd59576';

List<int> releaseFixture(String name) =>
    File('test/fixtures/release_list/$name').readAsBytesSync();

/// Платформа обновления-заглушка: ABI, папка загрузок, ответ PackageManager и итоги установки — от теста.
class FakeUpdatePlatform implements UpdatePlatform {
  FakeUpdatePlatform(this.dir);

  final String dir;
  List<String> abis = ['arm64-v8a', 'armeabi-v7a'];
  bool canInstall = true;
  int settingsOpened = 0;
  final installed = <String>[];

  /// [installApk]: просили ли поднять VPN после установки — по одному на установку.
  final reconnects = <bool>[];
  final results = StreamController<InstallOutcome>.broadcast();

  /// Что «прочитал» PackageManager; по умолчанию — наш пакет, тот же сертификат, версия [versionName].
  String versionName = '1.3.0';
  List<String> apkCerts = [testReleaseCert];
  List<String> installedCerts = [testReleaseCert];

  @override
  Future<List<String>> deviceAbis() async => abis;

  @override
  Future<String> updateDir() async => dir;

  @override
  Future<ApkFacts> inspectApk(String path) async {
    if (!File(path).existsSync()) {
      throw UpdateError(UpdateCodes.apkInvalid, 'no file');
    }
    return ApkFacts(
      packageName: releasePackage,
      versionName: versionName,
      versionCode: 2007,
      certSha256: apkCerts,
      installedPackage: releasePackage,
      installedVersionCode: 2001,
      installedCertSha256: installedCerts,
    );
  }

  @override
  Future<bool> canInstallPackages() async => canInstall;

  @override
  Future<void> openInstallSettings() async => settingsOpened++;

  @override
  Future<int> installApk(String path, {required bool reconnectVpn}) async {
    installed.add(path);
    reconnects.add(reconnectVpn);
    return installed.length;
  }

  @override
  Stream<InstallOutcome> get installResults => results.stream;
}

/// Контраст WCAG 2.1 двух цветов (1:1 — 21:1).
double contrastRatio(Color a, Color b) {
  final la = a.computeLuminance();
  final lb = b.computeLuminance();
  final hi = la > lb ? la : lb;
  final lo = la > lb ? lb : la;
  return (hi + 0.05) / (lo + 0.05);
}
