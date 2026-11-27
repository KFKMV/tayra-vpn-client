// Служба Windows TayraVpn — заглушка канала для тестов виджетов (docs/08-windows-architecture.md, «Канал»): те же
// методы, поля и правила владельца устройства, что у core/winsvc (Owner, methods.go), и лента — запросом службы к
// панели-заглушке по адресу ленты устройства. Интерфейс говорит с ней настоящим PipeVpnBridge.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/account/account_controller.dart';
import 'package:tayra_vpn/src/account/api_route.dart';
import 'package:tayra_vpn/src/account/bootstrap.dart';
import 'package:tayra_vpn/src/account/device_store.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/config.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/platform/windows/ipc.dart';
import 'package:tayra_vpn/src/platform/windows/pipe_vpn_bridge.dart';
import 'package:tayra_vpn/src/platform/windows/win32_pipe.dart';
import 'package:tayra_vpn/src/reports/block_report_queue.dart';
import 'package:tayra_vpn/src/session_store.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';
import 'package:tayra_vpn/src/update/update_config.dart';
import 'package:tayra_vpn/src/update/update_controller.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

/// Пользователи Windows этого компьютера (SID).
const windowsUserA = 'S-1-5-21-1-2-3-1001';
const windowsUserB = 'S-1-5-21-1-2-3-1002';

/// Идентификатор устройства, который «служба» создала для компьютера.
const windowsDeviceId = 'win-0123456789abcdef0123456789abcdef';

class FakeWindowsService {
  FakeWindowsService(this.net);

  /// Сеть службы до панели (тот же MockClient, что у панели-заглушки).
  final http.Client net;

  String? owner;
  String? feedUrl;
  Uint8List? feed;
  String? etag;
  int feedRev = 0;
  String? lastFeedError;
  String state = 'disconnected';
  String? errorCode;
  String killSwitch = 'off';

  /// `kill_switch_reason` при `holding` (например, `boot_connect` — интернет закрыт с включения компьютера).
  String? killSwitchReason;
  int? since;

  /// Итог проверки сети мимо туннеля (`direct_net`, core/winsvc/netcheck.go); null — проверки нет.
  Map<String, Object?>? directNet;

  /// Чем кончается connect при ленте: null — подключено, иначе — отказ с этим кодом.
  String? connectFails;

  /// Чем кончается disconnect: null — отключено; иначе — отказ снятия фильтров (как у службы: состояние failed с этим
  /// кодом, kill switch держит).
  String? disconnectFails;

  /// disconnect принят, но состояние не меняется и не публикуется (служба зависла).
  bool disconnectHangs = false;

  /// (пользователь, метод) по порядку — в том числе отказанные.
  final calls = <(String, String)>[];
  final keys = <String>[];
  final logLines = [
    '2026-11-01T10:00:00.000Z info  service TayraVpn build test, ipc protocol 1, console false',
    '2026-11-01T10:00:01.000Z info  device owner: none (no device passed to the service yet)',
  ];
  final _subs = <(String, StreamController<Map<String, Object?>>)>[];

  static const _ownerOnly = {
    'connect',
    'disconnect',
    'device.set',
    'device.clear',
    'wg.key',
    'device.id',
    'feed.state',
    'feed.refresh',
    'log.read',
    'log.retention',
    'feed.start',
    'boot.connect',
    'update.check',
    'update.install',
    'update.cancel',
    'update.state',
  };

  /// Обновление у службы (update.*, core/winsvc/update.go): выпуск, который «найдёт» проверка (null — новее нет), отказ
  /// следующего действия, фаза и запуск установщика.
  Map<String, Object?>? updateRelease;
  String? updateFails;
  String updatePhase = 'idle';
  String updateChannel = '';
  int updateReceived = 0;
  int updateCheckedMs = 0;
  Map<String, Object?>? updateError;
  int? installerStarted;

  /// Фазы, через которые служба проходит до итога (каждый update.state — следующая): проверка и загрузка.
  final updateSteps = <String>[];

  Map<String, Object?> updateState() => {
    'phase': updatePhase,
    'channel': updateChannel,
    'installed_code': 1,
    'release':
        updatePhase == 'available' ||
            updatePhase == 'downloading' ||
            updatePhase == 'verifying' ||
            updatePhase == 'installing'
        ? updateRelease
        : null,
    'received': updateReceived,
    'from_mirror': false,
    'error': updateError,
    'checked_at_ms': updateCheckedMs,
    'authenticode': 'if_signed',
  };

  /// Срок хранения журнала у службы (log.retention); null — интерфейс не передавал (у службы — 0 по умолчанию).
  int? retentionDays;

  /// «Подключать VPN при включении компьютера» у службы (boot.connect); null — интерфейс не передавал (у службы —
  /// false по умолчанию).
  bool? connectOnBoot;

  /// Параметры последнего feed.start (подпись проверяет настоящая служба — core/winsvc; здесь — запись).
  Map<String, Object?>? startFeed;

  /// Код отказа feed.start (как у службы: start_feed_off, start_feed_signature_invalid…); null — принять.
  String? startFeedFails;

  PipeTransport client(String user) => _Client(this, user);

  /// Методы, которые вызвал пользователь [user] (и принятые, и отказанные).
  List<String> callsOf(String user) => [
    for (final (u, m) in calls)
      if (u == user) m,
  ];

  String relation(String user) => owner == null
      ? 'none'
      : owner == user
      ? 'self'
      : 'other';

  Map<String, Object?> status(String user) => {
    'state': state,
    'error_code': errorCode,
    'connect_step': null,
    'current': null,
    'connected_since_ms': since,
    'kill_switch': killSwitch,
    'kill_switch_reason': killSwitch == 'holding' ? killSwitchReason : null,
    'feed_source': feedUrl != null,
    'owner': relation(user),
    'variants': <Object?>[],
    'place_pinned': false,
    'protocol_pinned': false,
    'feed_rev': feedRev,
    'direct_net': directNet,
    'core': '0.2.0',
    'build': 'test',
    'protocol': 1,
    'engines': [
      {
        'name': 'sing-box',
        'engines': ['sing-box'],
        'profiles': <String>[],
        'module': 'github.com/sagernet/sing-box',
        'version': 'v1.14.3',
        'license': 'GPL-3.0-or-later',
        'built': true,
      },
    ],
  };

  void publish() {
    for (final (user, c) in _subs) {
      c.add({'event': 'status', 'data': status(user)});
    }
  }

  Map<String, Object?> _feedView() => {
    if (feed != null) 'body': base64.encode(feed!),
    'etag': ?etag,
    'from_cache': lastFeedError != null && feed != null,
    'error_code': ?lastFeedError,
  };

  Future<Object?> _call(
    String user,
    String method,
    Map<String, Object?>? p,
  ) async {
    calls.add((user, method));
    // Исключение (решение 01.11.2026, core/winsvc/owner.go): пока kill switch держит без туннеля, другой пользователь
    // может «Отключить».
    final holdingDisconnect = method == 'disconnect' && killSwitch == 'holding';
    if (_ownerOnly.contains(method) &&
        relation(user) == 'other' &&
        !holdingDisconnect) {
      throw IpcError(
        'vpn_not_owner',
        'the vpn of this computer is controlled by another windows user',
      );
    }
    switch (method) {
      case 'status':
        return status(user);
      case 'device.set':
        final url = Uri.parse(p!['feed_url']! as String);
        if (url.scheme != 'https' || url.host.isEmpty) {
          throw IpcError('feed_source_invalid', 'feed url must be https');
        }
        owner = user;
        feedUrl = '$url';
        publish();
        return <String, Object?>{};
      case 'device.clear':
        feedUrl = null;
        feed = null;
        etag = null;
        lastFeedError = null;
        owner = null;
        feedRev++;
        state = 'disconnected';
        killSwitch = 'off';
        since = null;
        publish();
        return <String, Object?>{};
      case 'wg.key':
        if (p?['rotate'] == true || keys.isEmpty) {
          keys.add(base64.encode(List.filled(32, keys.length + 1)));
        }
        return {'public_key': keys.last};
      case 'device.id':
        return {'device_id': windowsDeviceId, 'model': 'LENOVO 20XW'};
      case 'feed.state':
        return _feedView();
      case 'feed.refresh':
        final url = feedUrl;
        if (url == null) {
          lastFeedError = 'feed_source_missing';
          return _feedView();
        }
        try {
          final r = await net.get(
            Uri.parse(url),
            headers: {'If-None-Match': ?etag},
          );
          if (r.statusCode == 200) {
            feed = r.bodyBytes;
            etag = r.headers['etag'];
            lastFeedError = null;
            feedRev++;
            publish();
          } else if (r.statusCode == 304) {
            lastFeedError = null;
          } else {
            lastFeedError = 'http_${r.statusCode}';
          }
        } on http.ClientException {
          lastFeedError = 'network';
        }
        return _feedView();
      case 'connect':
        if (feed == null) {
          state = 'failed';
          errorCode = 'feed_missing';
        } else if (connectFails case final code?) {
          state = 'failed';
          errorCode = code;
        } else {
          state = 'connected';
          errorCode = null;
          killSwitch = 'on';
          since = 1700000000000;
        }
        publish();
        return <String, Object?>{};
      case 'disconnect':
        if (disconnectHangs) return <String, Object?>{};
        if (disconnectFails case final code?) {
          state = 'failed';
          errorCode = code;
          killSwitch = 'holding';
          publish();
          return <String, Object?>{};
        }
        state = 'disconnected';
        errorCode = null;
        killSwitch = 'off';
        since = null;
        publish();
        return <String, Object?>{};
      case 'log.read':
        return {'lines': logLines};
      case 'log.retention':
        final days = p!['days']! as int;
        final changed = days != (retentionDays ?? 0);
        retentionDays = days;
        return {'days': days, 'changed': changed};
      case 'boot.connect':
        final on = p!['enabled']! as bool;
        final changed = on != (connectOnBoot ?? false);
        connectOnBoot = on;
        return {'enabled': on, 'changed': changed};
      case 'update.check':
        if (updateFails case final code?) {
          throw IpcError(code, 'update.check refused');
        }
        updateChannel = p!['channel']! as String;
        updateError = null;
        updatePhase = 'checking';
        updateSteps
          ..clear()
          ..add(updateRelease == null ? 'up_to_date' : 'available');
        return updateState();
      case 'update.install':
        if (updatePhase != 'available' ||
            p!['version_code'] != updateRelease?['version_code']) {
          throw IpcError('update_not_available', 'check again');
        }
        updateError = null;
        updatePhase = 'downloading';
        final size = updateRelease!['size_bytes']! as int;
        updateSteps
          ..clear()
          ..addAll(['downloading:${size ~/ 2}', 'verifying', 'installing']);
        return updateState();
      case 'update.cancel':
        if (updatePhase == 'downloading') {
          updatePhase = 'available';
          updateSteps.clear();
        }
        return updateState();
      case 'update.state':
        if (updateSteps.isNotEmpty) {
          final next = updateSteps.removeAt(0);
          final (phase, got) = next.contains(':')
              ? (next.split(':')[0], int.parse(next.split(':')[1]))
              : (next, updateReceived);
          updatePhase = phase;
          updateReceived = got;
          if (phase == 'available' || phase == 'up_to_date') {
            updateCheckedMs = DateTime.utc(
              2026,
              11,
              3,
              12,
            ).millisecondsSinceEpoch;
          }
          if (phase == 'installing') {
            installerStarted = updateRelease!['version_code']! as int;
          }
        }
        return updateState();
      case 'feed.start':
        if (feedUrl == null) {
          throw IpcError('feed_source_missing', 'no device feed url');
        }
        startFeed = p;
        if (startFeedFails case final code?) {
          throw IpcError(code, 'feed.start refused');
        }
        feed = base64.decode(p!['feed']! as String);
        etag = null;
        feedRev++;
        publish();
        return _feedView();
    }
    throw IpcError('ipc_method_unknown', 'method $method');
  }
}

class _Client implements PipeTransport {
  _Client(this.service, this.user);

  final FakeWindowsService service;
  final String user;

  @override
  Future<PipeCallResult> call(
    String method,
    Map<String, Object?>? params, {
    Duration? timeout,
  }) async => PipeCallResult({
    'protocol': 1,
    'build': 'test',
    'core': '0.2.0',
    'signed': false,
  }, await service._call(user, method, params));

  @override
  Stream<Map<String, Object?>> events() {
    late final StreamController<Map<String, Object?>> c;
    c = StreamController<Map<String, Object?>>(
      onListen: () {
        service._subs.add((user, c));
        c.add({'event': 'status', 'data': service.status(user)});
      },
      onCancel: () => service._subs.removeWhere((x) => x.$2 == c),
    );
    return c.stream;
  }
}

/// Платформа Windows в тестах: что есть у Windows ([PlatformFeatures.windows]), идентификатор — от службы, как у
/// WindowsPlatform; браузер и «Поделиться» — заглушка ([FakePlatform]).
class WindowsTestPlatform extends FakePlatform {
  WindowsTestPlatform(this.bridge) {
    features = PlatformFeatures.windows;
  }

  final PipeVpnBridge bridge;

  @override
  Future<DeviceIdentity> identity() async {
    try {
      return await bridge.deviceIdentity();
    } on Exception catch (e) {
      throw PlatformCommandError('device_id_unavailable', '$e');
    }
  }
}

class WindowsHarness {
  WindowsHarness(this.services, this.panel, this.platform, this.service);

  final AppServices services;
  final FakePanel panel;
  final WindowsTestPlatform platform;
  final FakeWindowsService service;
}

/// Приложение Windows пользователя [user] с [service] (общим для пользователей одного компьютера).
Future<WindowsHarness> windowsHarness({
  required FakePanel panel,
  required FakeWindowsService service,
  String user = windowsUserA,
  String? token,
  AppDeviceRecord? device,
  Map<String, String> settings = const {'language': 'en'},
}) async {
  final log = AppLog();
  final bridge = PipeVpnBridge(
    log: log,
    transport: service.client(user),
    eventsRetry: const Duration(seconds: 2),
  );
  final vpn = VpnController(bridge, log);
  final platform = WindowsTestPlatform(bridge);
  late final AppServices s;
  final update = UpdateNotice(log, build: 1);
  final api = TayraApi(
    endpoints: EndpointPool.single(Uri.parse('https://app.example.net')),
    userAgent: 'TayraWindows/0.9.0 (1)',
    timeout: const Duration(seconds: 5),
    sessionToken: () => s.sessionToken,
    httpClient: panel.client(),
    onClientUpdate: update.report,
  );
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
    config: AppConfig.parse(apiUrl: '', timeoutSeconds: '', log: log),
    settings: store,
    tokens: MemoryTokenStore(token),
    api: api,
    vpn: vpn,
    platform: platform,
    account: account,
    update: update,
    // Windows: обновление делает служба (W4, update.*; main.dart): ключей списка у интерфейса нет.
    updates: UpdateController(
      config: UpdateConfig(keys: const [], mirror: null),
      client: panel.client(),
      timeout: const Duration(seconds: 5),
      userAgent: 'TayraWindows/0.9.0 (1)',
      store: MemoryUpdateStore(),
      platform: FakeUpdatePlatform(Directory.systemTemp.path),
      settings: store,
      log: log,
      installedBuild: 1,
      vpnOn: () => false,
      service: bridge,
      servicePoll: const Duration(milliseconds: 10),
    ),
    reports: BlockReportQueue(MemoryQueueStore(), log),
    route: ApiRoute(api: api, vpn: vpn, account: account, log: log),
    bootstrap: BootstrapKeys(MemoryBootstrapKeyStore()),
    sessionToken: token,
  );
  await vpn.start();
  await account.start();
  await account.loadConfig();
  return WindowsHarness(s, panel, platform, service);
}
