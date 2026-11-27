import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../log.dart';
import '../settings/local_settings.dart';
import 'vpn_api.g.dart';

export 'vpn_api.g.dart'
    show
        FeedSource,
        FeedState,
        LeakProtection,
        ManualAction,
        ServiceSettings,
        VpnBlockCheck,
        VpnBlockCheckItem,
        VpnBlockReport,
        VpnBlocking,
        VpnEngine,
        VpnHold,
        VpnStateKind,
        VpnSettingsApply,
        VpnStatus,
        VpnSwitch,
        VpnVariant;

/// Команды службе VPN — через мост Pigeon (vpn_api.g.dart) или заглушку в тестах.
abstract interface class VpnBridge {
  Future<bool> requestPermission();

  /// Нужен ли системный запрос разрешения VPN (Kotlin: `VpnService.prepare(context) != null`).
  Future<bool> vpnPermissionNeeded();

  /// Источник ленты службе (адрес ленты с токеном устройства и параметры запроса).
  Future<void> setFeedSource(FeedSource source);
  Future<void> clearFeedSource();

  /// Лента службы после запроса по ETag (отказ запроса — в [FeedState.errorCode]).
  Future<FeedState> refreshFeed();
  Future<FeedState> feedState();

  /// Лента от интерфейса службе (служба свою не получила); ответ — лента службы после неё.
  Future<FeedState> handFeed(Uint8List body, String? etag);

  /// Отказ «Подключить» в интерфейсе до команды службе — в журнал переключений службы.
  Future<void> recordConnectFailure(String code);

  /// «Подключить»: ленту и вход служба берёт сама (подбор «Авто», docs/07-configuration.md).
  Future<void> connect();
  Future<void> disconnect();
  Future<VpnStatus> status();
  Future<void> probeAll();
  Future<void> revert();
  Future<List<VpnSwitch>> switchLog();

  /// Журнал службы :vpn и ядра из её файла (виден и когда служба не отвечает), без строк старше [retentionDays] дней.
  Future<List<String>> serviceLog(int retentionDays);

  /// Открытый ключ WireGuard/AmneziaWG устройства от службы :vpn; [rotate] — новая пара.
  Future<String> wgPublicKey(bool rotate);

  /// Настройки службы (служба хранит их сама и применяет сразу).
  Future<void> setServiceSettings(ServiceSettings settings);

  /// Итоги проверок блокировки, ждущие отчёта; служба удаляет их после [ackBlockReports].
  Future<List<VpnBlockReport>> blockReports();
  Future<void> ackBlockReports(List<String> reportIds);

  /// Постоянная VPN и «Блокировать соединения без VPN» глазами Android (только про Tayra).
  Future<LeakProtection> leakProtection();

  /// VPN-движки сборки и их версии от службы :vpn (раздел «О приложении»).
  Future<List<VpnEngine>> engines();
}

/// [VpnHold.reason] службы Windows: kill switch WFP держит без туннеля — интернет закрыт до подключения или «Отключить»
/// (docs/08-windows-architecture.md, «Kill switch»). На Android такой причины нет.
const killSwitchHoldReason = 'kill_switch';

/// [VpnHold.reason] службы Windows: kill switch держит с включения компьютера, пока VPN не подключится («Подключать VPN
/// при включении компьютера», `kill_switch_reason: boot_connect`; решение владельца 03.11.2026, docs/08) — служба
/// пробует снова, интернет возвращает «Отключить». Тот же kill switch, что [killSwitchHoldReason], со своим текстом и
/// предупреждением, которое показывается всегда (notifications.dart).
const killSwitchBootHoldReason = 'kill_switch_boot';

/// Kill switch службы Windows держит без туннеля — по любой причине ([killSwitchHoldReason],
/// [killSwitchBootHoldReason]): интернет компьютера закрыт до подключения или «Отключить».
bool isKillSwitchHold(VpnHold? h) =>
    h?.reason == killSwitchHoldReason || h?.reason == killSwitchBootHoldReason;

/// Мост, который сам приносит состояние службы потоком (Windows: канал событий службы TayraVpn, PipeVpnBridge), а не
/// через [VpnStatusListener] Pigeon (Android). [VpnController.start] подписывается на него вместо Pigeon.
abstract interface class VpnStatusEvents {
  Stream<VpnStatus> statusEvents();

  /// Новая лента службы (Windows: номер ленты `feed_rev` в состоянии сменился — мост перечитал её), как
  /// [VpnStatusListener.onFeed] на Android.
  Stream<FeedState> feedEvents();

  /// Кем этот пользователь приходится владельцу устройства у службы (Windows: поле `owner` состояния).
  ValueListenable<VpnOwner> get owner;

  /// Итог проверки сети мимо туннеля службой (Windows: поле `direct_net` состояния); null — итога нет.
  ValueListenable<DirectNetCheck?> get directNet;
}

/// Итог проверки сети мимо туннеля (служба Windows: поле `direct_net` состояния, core/winsvc/netcheck.go; docs/08,
/// «Проверка сети без VPN»). Служба проверяет сеть сама, пока VPN не подключён и её kill switch не стоит: при запуске,
/// при смене сети, после отключения и раз в минуту, пока итог не [DirectNetResult.ok].
enum DirectNetResult {
  /// DNS и TCP 443 до хоста ленты (без устройства — до хоста замера) работают.
  ok('ok'),

  /// Маршрута по умолчанию нет: сети нет вовсе.
  noNetwork('no_network'),

  /// Маршрут есть, а ни одно имя не разрешилось через DNS системы.
  dnsFailed('dns_failed'),

  /// Маршрут и DNS в порядке, а TCP 443 не открылся ни к одному хосту: соединения блокирует программа на компьютере
  /// (kill switch другого VPN, межсетевой экран) или сеть перед ним. Пользователю — `direct_tcp_blocked`.
  tcpBlocked('tcp_blocked'),

  /// Хост замера отвечает, а хост ленты — нет: сервис недоступен из этой сети.
  feedUnreachable('feed_unreachable');

  const DirectNetResult(this.wire);

  /// Значение поля `result` у службы.
  final String wire;
}

/// Последняя проверка сети мимо туннеля: итог, время конца (мс эпохи) и имена provider WFP других программ с
/// фильтрами блокировки (например, «NordVPN»; пусто — нет или список не читался — причина в журнале службы).
class DirectNetCheck {
  const DirectNetCheck({
    required this.result,
    required this.atMillis,
    required this.blockers,
  });

  final DirectNetResult result;
  final int atMillis;
  final List<String> blockers;

  @override
  bool operator ==(Object other) =>
      other is DirectNetCheck &&
      other.result == result &&
      other.atMillis == atMillis &&
      listEquals(other.blockers, blockers);

  @override
  int get hashCode => Object.hash(result, atMillis, Object.hashAll(blockers));

  @override
  String toString() =>
      '${result.wire}${blockers.isEmpty ? '' : ' (other programs: ${blockers.join(', ')})'}';
}

/// Кто управляет VPN этого компьютера (Windows: владелец устройства у службы — пользователь Windows, который передал ей
/// устройство; docs/08, «Владелец устройства и другие пользователи Windows»).
enum VpnOwner {
  /// Владельца у платформы нет: VPN телефона — у приложения этого пользователя (Android).
  notApplicable,

  /// Служба ещё не ответила (или недоступна): неизвестно.
  unknown,

  /// Устройства у службы нет: его передаст тот, кто войдёт первым.
  none,

  /// Этот пользователь Windows — владелец.
  self,

  /// VPN настроил другой пользователь Windows: этому — только состояние.
  other,
}

/// Откуда интерфейс берёт итоги проверок блокировки (VpnController; в тестах — заглушка; reports/block_report_intake.dart).
/// Отказ — [VpnCommandError] с кодом.
abstract interface class BlockReportSource {
  Future<List<VpnBlockReport>> blockReports();
  Future<void> ackBlockReports(List<String> reportIds);
}

/// Источник открытого ключа WireGuard/AmneziaWG устройства (служба :vpn; в тестах — заглушка).
abstract interface class WgKeySource {
  /// Отказ — [VpnCommandError] с кодом.
  Future<String> wgPublicKey({required bool rotate});
}

/// Мост, служба которого принимает стартовую ленту упаковки бота только с подписью панели (Windows: `feed.start`,
/// docs/08, «Вход на Windows»): подпись служба проверяет ключом своей сборки сама.
abstract interface class StartFeedBridge {
  Future<FeedState> handStartFeed(
    Uint8List body, {
    required int expires,
    required String signature,
  });
}

/// Лента native-v1 — у службы :vpn (docs/03-storage-and-secrets.md, «Лента в службе»): интерфейс передаёт ей источник
/// и получает ленту для экранов. Отказ команды — [VpnCommandError] с кодом.
abstract interface class FeedService {
  Future<void> setFeedSource(FeedSource source);
  Future<void> clearFeedSource();
  Future<FeedState> refreshFeed();

  /// Запасной путь «Подключить»: лента, взятая интерфейсом своим клиентом API, — службе (docs/07, «Лента в службе»).
  Future<FeedState> handFeed(Uint8List body, String? etag);

  /// Стартовая лента упаковки бота с подписью панели (Windows, [StartFeedBridge]); [expires] — срок упаковки, секунды
  /// Unix. Мост без этого пути — [VpnCommandError] `start_feed_off`.
  Future<FeedState> handStartFeed(
    Uint8List body, {
    required int expires,
    required String signature,
  });

  /// Последняя лента, которую сообщила служба (при привязке, по запросу и при каждой новой).
  ValueListenable<FeedState> get feed;
}

/// Мост Pigeon к Kotlin (MainActivity → TayraVpnService в процессе :vpn).
class PigeonVpnBridge implements VpnBridge {
  final _api = VpnHostApi();

  @override
  Future<bool> requestPermission() => _api.requestPermission();

  @override
  Future<bool> vpnPermissionNeeded() => _api.vpnPermissionNeeded();

  @override
  Future<void> setFeedSource(FeedSource source) => _api.setFeedSource(source);

  @override
  Future<void> clearFeedSource() => _api.clearFeedSource();

  @override
  Future<FeedState> refreshFeed() => _api.refreshFeed();

  @override
  Future<FeedState> feedState() => _api.feedState();

  @override
  Future<FeedState> handFeed(Uint8List body, String? etag) =>
      _api.handFeed(body, etag);

  @override
  Future<void> recordConnectFailure(String code) =>
      _api.recordConnectFailure(code);

  @override
  Future<void> connect() => _api.connect();

  @override
  Future<void> disconnect() => _api.disconnect();

  @override
  Future<VpnStatus> status() => _api.status();

  @override
  Future<void> probeAll() => _api.probeAll();

  @override
  Future<void> revert() => _api.revert();

  @override
  Future<List<VpnSwitch>> switchLog() => _api.switchLog();

  @override
  Future<List<String>> serviceLog(int retentionDays) =>
      _api.serviceLog(retentionDays);

  @override
  Future<String> wgPublicKey(bool rotate) => _api.wgPublicKey(rotate);

  @override
  Future<void> setServiceSettings(ServiceSettings settings) =>
      _api.setServiceSettings(settings);

  @override
  Future<LeakProtection> leakProtection() => _api.leakProtection();

  @override
  Future<List<VpnEngine>> engines() => _api.engines();

  @override
  Future<List<VpnBlockReport>> blockReports() => _api.blockReports();

  @override
  Future<void> ackBlockReports(List<String> reportIds) =>
      _api.ackBlockReports(reportIds);
}

/// Ошибка команды службе: код (vpn_service_unavailable и др., docs/05-errors.md) и текст для журнала.
class VpnCommandError implements Exception {
  VpnCommandError(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'VpnCommandError($code): $message';
}

/// Состояние VPN для интерфейса: подписка на VpnStatusListener, лента службы и команды службе.
/// VPN включён: подключён, подключается, проверяется, подбирает вариант или переподключается (не «не подключено»,
/// не отключается и не отказ). Так решает обновление, поднимать ли VPN после установки (`update_reconnect_vpn`).
bool vpnIsOn(VpnStateKind s) => switch (s) {
  VpnStateKind.connecting ||
  VpnStateKind.probing ||
  VpnStateKind.connected ||
  VpnStateKind.checking ||
  VpnStateKind.selecting ||
  VpnStateKind.reconnecting => true,
  VpnStateKind.disconnected ||
  VpnStateKind.disconnecting ||
  VpnStateKind.failed => false,
};

class VpnController extends ValueNotifier<VpnStatus>
    implements VpnStatusListener, WgKeySource, FeedService, BlockReportSource {
  VpnController(this._bridge, this._log) : super(emptyStatus());

  final VpnBridge _bridge;
  final AppLog _log;
  final _feed = ValueNotifier(FeedState(fromCache: false, viaReserve: false));

  /// Состояние до ответа службы: не подключено, служба не привязана.
  static VpnStatus emptyStatus() => VpnStatus(
    state: VpnStateKind.disconnected,
    action: ManualAction.none,
    serviceBound: false,
    variants: const [],
    protocolPinned: false,
    placePinned: false,
    revertible: false,
    handedOver: false,
  );

  @override
  ValueListenable<FeedState> get feed => _feed;

  /// Кто управляет VPN компьютера ([VpnOwner]): на Windows — от моста службы, на Android владельца нет
  /// ([VpnOwner.notApplicable], без подстановки: у платформы этого понятия нет).
  ValueListenable<VpnOwner> get owner => switch (_bridge) {
    final VpnStatusEvents e => e.owner,
    _ => _noOwner,
  };
  static final _noOwner = ValueNotifier(VpnOwner.notApplicable);

  /// Итог проверки сети мимо туннеля службой ([DirectNetCheck]): на Windows — от моста службы; служба Android такой
  /// проверки не делает — всегда null (у платформы её нет, это не подстановка).
  ValueListenable<DirectNetCheck?> get directNet => switch (_bridge) {
    final VpnStatusEvents e => e.directNet,
    _ => _noDirectNet,
  };
  static final _noDirectNet = ValueNotifier<DirectNetCheck?>(null);

  StreamSubscription<VpnStatus>? _events;
  StreamSubscription<FeedState>? _feedEvents;

  /// Подписывается на состояния службы (Android — Pigeon [VpnStatusListener], Windows — поток моста [VpnStatusEvents])
  /// и читает текущее состояние и ленту. [listen] = false — в тестах без движка.
  Future<void> start({bool listen = true}) async {
    if (listen) {
      if (_bridge case final VpnStatusEvents events) {
        _events = events.statusEvents().listen(
          onStatus,
          onError: (Object e) => _log.error('vpn status events failed', e),
        );
        _feedEvents = events.feedEvents().listen(
          onFeed,
          onError: (Object e) => _log.error('vpn feed events failed', e),
        );
      } else {
        VpnStatusListener.setUp(this);
      }
    }
    try {
      value = await _bridge.status();
    } on PlatformException catch (e) {
      _log.error('vpn status is not available', e);
    }
    try {
      _feed.value = await _bridge.feedState();
    } on PlatformException catch (e) {
      // Windows: ленту службы получает только владелец устройства (vpn_not_owner) — экраны без ленты, причина в журнале.
      _log.error('vpn service feed is not available', e);
    }
  }

  @override
  void onStatus(VpnStatus status) {
    final code = status.errorCode == null ? '' : ' code=${status.errorCode}';
    if (status.state != value.state ||
        status.errorCode != value.errorCode ||
        status.serviceBound != value.serviceBound) {
      _log.info(
        'vpn status: ${status.state.name}$code action=${status.action.name} bound=${status.serviceBound}',
      );
    }
    value = status;
  }

  @override
  void onFeed(FeedState feed) {
    _log.info(
      'vpn service feed: ${feed.body == null ? 'none' : '${feed.body!.length} bytes'}'
      '${feed.fromCache ? ' (saved, not confirmed by the panel)' : ''}'
      '${feed.errorCode == null ? '' : ', last request ${feed.errorCode}'}',
    );
    _feed.value = feed;
  }

  /// «Подключить»: сначала разрешение VPN, затем команда службе (лента и вход — её). Отказ — [VpnCommandError].
  Future<void> connect() async {
    final granted = await _run('requestPermission', _bridge.requestPermission);
    if (!granted) {
      _log.warn('vpn permission denied by the user');
      throw VpnCommandError(
        'vpn_permission_denied',
        'the user did not allow the VPN',
      );
    }
    _log.info('vpn connect: the service takes its saved feed and chooses');
    await _run('connect', _bridge.connect);
  }

  /// Нужен ли системный запрос разрешения VPN: true — [connect] покажет системное окно (перед ним интерфейс показывает
  /// пояснение, screens/vpn_permission_intro.dart); false — разрешение выдано. Отказ — [VpnCommandError].
  Future<bool> vpnPermissionNeeded() =>
      _run('vpnPermissionNeeded', _bridge.vpnPermissionNeeded);

  @override
  Future<void> setFeedSource(FeedSource source) =>
      _run('setFeedSource', () => _bridge.setFeedSource(source));

  @override
  Future<void> clearFeedSource() =>
      _run('clearFeedSource', _bridge.clearFeedSource);

  @override
  Future<FeedState> refreshFeed() async {
    final f = await _run('refreshFeed', _bridge.refreshFeed);
    _feed.value = f;
    return f;
  }

  @override
  Future<FeedState> handFeed(Uint8List body, String? etag) async {
    final f = await _run('handFeed', () => _bridge.handFeed(body, etag));
    _feed.value = f;
    return f;
  }

  @override
  Future<FeedState> handStartFeed(
    Uint8List body, {
    required int expires,
    required String signature,
  }) async {
    final b = _bridge;
    if (b is! StartFeedBridge) {
      throw VpnCommandError(
        'start_feed_off',
        'this vpn service takes the start feed with handFeed, not signed',
      );
    }
    final StartFeedBridge start = b as StartFeedBridge;
    final f = await _run(
      'handStartFeed',
      () => start.handStartFeed(body, expires: expires, signature: signature),
    );
    _feed.value = f;
    return f;
  }

  /// Отказ «Подключить» до команды службе — в её журнал переключений (там видны и удачные, и неудачные попытки).
  /// Служба недоступна — строка в журнале интерфейса: сам отказ пользователь уже видит на экране.
  Future<void> recordConnectFailure(String code) async {
    try {
      await _bridge.recordConnectFailure(code);
    } on PlatformException catch (e) {
      _log.warn(
        'connect failure $code is not recorded by the vpn service: ${e.code}',
      );
    }
  }

  /// Замер протоколов места — по входу на протокол, у текущей ноды (открыта панель протоколов; docs/07, «Бюджет
  /// замеров»); итоги придут в [onStatus].
  Future<void> probeAll() => _run('probeAll', _bridge.probeAll);

  /// «Вернуть» — на вариант до последнего перехода.
  Future<void> revert() => _run('revert', _bridge.revert);

  /// Журнал переключений службы, старые записи первыми.
  Future<List<VpnSwitch>> switchLog() => _run('switchLog', _bridge.switchLog);

  /// Журнал службы и ядра для выгрузки в поддержку, без строк старше [retentionDays] дней (`log_retention_days`).
  Future<List<String>> serviceLog(int retentionDays) =>
      _run('serviceLog', () => _bridge.serviceLog(retentionDays));

  /// Итоги проверок блокировки, ждущие отчёта (reports/block_report_intake.dart).
  @override
  Future<List<VpnBlockReport>> blockReports() =>
      _run('blockReports', _bridge.blockReports);

  /// Итоги поставлены в очередь отчётов (или отброшены с причиной в журнале): служба их удаляет.
  @override
  Future<void> ackBlockReports(List<String> reportIds) =>
      _run('ackBlockReports', () => _bridge.ackBlockReports(reportIds));

  @override
  Future<String> wgPublicKey({required bool rotate}) =>
      _run('wgPublicKey', () => _bridge.wgPublicKey(rotate));

  Future<void> disconnect() => _run('disconnect', _bridge.disconnect);

  /// Постоянная VPN и блокировка без VPN (экран «Защита от утечек»). Отказ — [VpnCommandError]: экран пишет
  /// «неизвестно».
  Future<LeakProtection> leakProtection() =>
      _run('leakProtection', _bridge.leakProtection);

  /// VPN-движки сборки от службы (раздел «О приложении»). Служба не ответила за [enginesWait] — [VpnCommandError]
  /// `vpn_service_unavailable` со строкой в журнале (ответа без срока экран ждал бы вечно); ядро не загрузилось —
  /// `core_unavailable`.
  Future<List<VpnEngine>> engines() => _run(
    'engines',
    () => _bridge.engines().timeout(
      enginesWait,
      onTimeout: () => throw PlatformException(
        code: 'vpn_service_unavailable',
        message:
            'no engines from the vpn service in ${enginesWait.inSeconds} s',
      ),
    ),
  );

  /// Срок ответа службы о движках: привязка к ней ждётся до 10 с (VpnServiceClient.BIND_WAIT_MS), столько же и здесь.
  static const enginesWait = Duration(seconds: 10);

  /// Локальные настройки, которые нужны службе :vpn (`vpn_checks_while_asleep`, `log_retention_days`,
  /// `vpn_block_notice`, `vpn_block_checks`, `vpn_always_on_pause`, `vpn_connect_on_boot`), — ей при запуске и при
  /// каждом изменении. Служба не приняла — строка в журнале: она работает со своими сохранёнными значениями (по
  /// умолчанию — не будить телефон, журналы не хранить, уведомление блокировки в обычном канале, проверять блокировки,
  /// пауза при постоянной VPN, не подключаться при включении телефона) до следующей передачи.
  StreamSubscription<SettingsChange> syncServiceSettings(
    LocalSettingsStore settings,
  ) {
    unawaited(_sendServiceSettings(settings));
    return settings.changes
        .where((c) => serviceSettingKeys.contains(c.key))
        .listen((_) => unawaited(_sendServiceSettings(settings)));
  }

  /// Локальные настройки, которые передаются службе :vpn.
  static const serviceSettingKeys = {
    'vpn_checks_while_asleep',
    logRetentionDaysKey,
    'vpn_block_notice',
    'vpn_block_checks',
    'vpn_always_on_pause',
    connectOnBootKey,
  };

  Future<void> _sendServiceSettings(LocalSettingsStore settings) async {
    final s = ServiceSettings(
      checksWhileAsleep: settings.toggle('vpn_checks_while_asleep'),
      logRetentionDays: int.parse(settings.value(logRetentionDaysKey)),
      blockNotice: settings.toggle('vpn_block_notice'),
      blockChecks: settings.toggle('vpn_block_checks'),
      alwaysOnPause: settings.toggle('vpn_always_on_pause'),
      connectOnBoot: settings.toggle(connectOnBootKey),
    );
    try {
      await _run('setServiceSettings', () => _bridge.setServiceSettings(s));
      _log.info(
        'vpn service settings sent: checks_while_asleep=${s.checksWhileAsleep} '
        'log_retention_days=${s.logRetentionDays} block_notice=${s.blockNotice} '
        'block_checks=${s.blockChecks} always_on_pause=${s.alwaysOnPause} '
        'connect_on_boot=${s.connectOnBoot}',
      );
    } on VpnCommandError catch (e) {
      _log.warn(
        'vpn service settings are not delivered (${e.code}): the service keeps its saved values until the next start',
      );
    }
  }

  Future<T> _run<T>(String what, Future<T> Function() f) async {
    try {
      return await f();
    } on PlatformException catch (e) {
      _log.error('vpn $what failed', e);
      throw VpnCommandError(e.code, e.message ?? what);
    }
  }

  @override
  void dispose() {
    unawaited(_events?.cancel());
    unawaited(_feedEvents?.cancel());
    _feed.dispose();
    super.dispose();
  }
}
