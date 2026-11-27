// Мост Pigeon между интерфейсом Flutter и Kotlin (процесс приложения). Kotlin пересылает команды службе
// TayraVpnService в процессе :vpn (Messenger) и возвращает её состояние. После правки:
//   cd app && dart run pigeon --input pigeons/vpn_api.dart
// CI проверяет, что сгенерированные файлы совпадают с этим описанием (docs/04-build-and-release.md).
import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/vpn/vpn_api.g.dart',
    dartPackageName: 'tayra_vpn',
    kotlinOut:
        'android/app/src/main/kotlin/com/tayravpn/app/bridge/VpnApi.g.kt',
    kotlinOptions: KotlinOptions(package: 'com.tayravpn.app.bridge'),
    copyrightHeader: 'pigeons/copyright.txt',
  ),
)
/// Состояние автомата подключения службы (ConnectionStateMachine.kt).
enum VpnStateKind {
  disconnected,
  connecting,
  probing,
  connected,
  checking,
  selecting,
  reconnecting,
  disconnecting,
  failed,
}

/// Что может сделать пользователь при отказе. [pickProtocol] — выбранный протокол не отвечает: кнопки «Авто» и
/// «Другой протокол»; [pickPlaceAuto] — в выбранном месте не отвечает ни один вариант: предложение места «Авто».
enum ManualAction {
  none,
  retry,
  grantPermission,
  updateApp,
  contactSupport,
  pickProtocol,
  pickPlaceAuto,
}

/// Вариант подключения — вход ленты со статусом и последним замером службы (без адресов и ключей).
class VpnVariant {
  VpnVariant({
    required this.key,
    required this.node,
    required this.country,
    required this.city,
    required this.profile,
    required this.profileLabel,
    required this.choicePlace,
    required this.choiceProtocol,
    required this.status,
  });

  /// «нода/id».
  String key;
  String node;
  String country;
  String city;
  String profile;
  String profileLabel;
  bool choicePlace;
  bool choiceProtocol;

  /// "" — эта сборка может запустить вход; иначе код (engine_not_built, device_key_required, …).
  String status;

  /// Последний замер: null — не проверен; true — ответил через туннель; false — не ответил ([probeCode]).
  bool? probeOk;
  int? probeMillis;
  String? probeCode;
  int? probeAtMillis;
}

/// Запись журнала переключений: когда, с чего на что, причина, результат проверки.
class VpnSwitch {
  VpnSwitch({
    required this.atMillis,
    required this.reason,
    required this.probed,
    required this.answered,
    required this.result,
  });

  int atMillis;

  /// Вариант до перехода: подпись протокола, место (null — подключение).
  String? fromLabel;
  String? fromCountry;
  String? fromCity;

  /// Вариант после перехода (null — подбор не удался).
  String? toLabel;
  String? toCountry;
  String? toCity;

  /// Код причины: connect_last_working, connect_fastest, connect_manual, connect_failed, check_failed, primary_back,
  /// user_revert, choice_changed, feed_changed, network_changed (docs/07-configuration.md, «Подбор «Авто»»).
  String reason;
  int probed;
  int answered;
  int? millis;

  /// `ok` или код отказа.
  String result;
}

class VpnStatus {
  VpnStatus({
    required this.state,
    required this.action,
    required this.serviceBound,
    required this.variants,
    required this.protocolPinned,
    required this.placePinned,
    required this.revertible,
    required this.handedOver,
  });

  VpnStateKind state;

  /// Код ошибки (docs/05-errors.md) при state == failed; иначе null.
  String? errorCode;
  ManualAction action;

  /// Начало текущего подключения, мс от эпохи; null — не подключено.
  int? connectedSinceMillis;

  /// Служба :vpn доступна (привязка Messenger жива). false — состояние неизвестно, интерфейс так и пишет.
  bool serviceBound;

  /// Ключ текущего варианта; null — туннеля нет.
  String? current;

  /// Входы ленты со статусом и последним замером (для панели протоколов).
  List<VpnVariant> variants;

  /// В ленте выбран протокол (не «Авто»): переключения нет.
  bool protocolPinned;

  /// В ленте выбрано место (не «Авто»): подбор — только внутри него.
  bool placePinned;

  /// Есть вариант до последнего перехода: «Вернуть» доступно.
  bool revertible;

  /// Последняя запись журнала переключений.
  VpnSwitch? lastSwitch;

  /// Итог применения новых настроек устройства службой (лента с другими настройками при работающем VPN); null —
  /// с запуска службы такого не было.
  VpnSettingsApply? settingsApply;

  /// Блокировка приложений без VPN («Без интернета», kill switch для приложений; AppBlock.kt); null — блокировать
  /// нечего.
  VpnBlocking? blocking;

  /// Последний итог проверок блокировки этого подключения (BlockChecks.kt): экран отказа показывает, что, похоже,
  /// блокирует сеть; null — проверок не было.
  VpnBlockCheck? blockCheck;

  /// Шаг подключения при state == connecting: `feed` — запрос параметров подключения, `network` — ожидание сети,
  /// `servers` — поиск адресов серверов и запуск; null — шаг не сообщён (экран пишет «Подключаемся…»).
  String? connectStep;

  /// Интерфейс VPN без туннеля при постоянной VPN Android (AlwaysOnHold.kt): пауза после «Отключить» или подключение
  /// до запуска туннеля; null — не держится.
  VpnHold? hold;

  /// Android отдал VPN другому приложению (`onRevoke`: включили другой VPN или выключили Tayra в настройках VPN), и
  /// пользователь ещё не подключал Tayra снова: состояние — «не подключено», экран пишет «VPN передан другому
  /// приложению». Tayra сама VPN обратно не забирает (docs/07, «Передача VPN другому приложению»).
  bool handedOver;
}

/// Держащий интерфейс VPN службы (docs/07, «Постоянная VPN: пауза и предупреждение Android»).
class VpnHold {
  VpnHold({required this.reason, required this.mode});

  /// `pause` — «Отключить» при постоянной VPN; `connecting` — постоянная VPN подключается.
  String reason;

  /// `direct` — трафик идёт напрямую, без VPN; `blocked` — соединения заблокированы («Блокировать соединения без VPN»).
  String mode;
}

/// Итог проверок блокировки входа для экрана (без адресов): вывод и проверенный вариант.
class VpnBlockCheck {
  VpnBlockCheck({
    required this.verdict,
    required this.atMillis,
    required this.label,
    required this.country,
    required this.city,
  });

  /// ip_port, one_name, node_label, sni_zone, throttling, protocol_reset, undetermined (VPN-system docs/19; docs/07).
  String verdict;
  int atMillis;

  /// Подпись протокола и место проверенного варианта.
  String label;
  String country;
  String city;
}

/// Одна проверка 1–6 (CheckResult отчёта): ok, tls_error, reset, timeout, frozen, skipped.
class VpnBlockCheckItem {
  VpnBlockCheckItem({required this.check, required this.result});

  int check;
  String result;
  int? bytes;
  int? ms;
}

/// Итог проверок, ждущий отчёта на панель (PendingBlockReport службы): всё, кроме имени входа (интерфейс берёт его
/// из своей ленты), номера устройства и версии приложения.
class VpnBlockReport {
  VpnBlockReport({
    required this.reportId,
    required this.checkedAtMillis,
    required this.networkType,
    required this.node,
    required this.endpointId,
    required this.profile,
    required this.checks,
    required this.verdict,
    required this.fallback,
  });

  String reportId;
  int checkedAtMillis;

  /// wifi, mobile, ethernet, other.
  String networkType;
  String node;
  String endpointId;
  String profile;
  List<VpnBlockCheckItem> checks;
  String verdict;

  /// Профиль варианта, через который подключено в момент итога; "" — ни через какой.
  String fallback;
}

/// Блокирующий VPN службы, пока VPN не подключён (docs/07, «Блокировка приложений»).
class VpnBlocking {
  VpnBlocking({
    required this.active,
    required this.allExcept,
    required this.apps,
    required this.killSwitch,
  });

  /// Блокирующий TUN поднят.
  bool active;

  /// true — блокируются все приложения, кроме [apps] исключённых (kill switch при «все» и «мимо VPN»); false — только
  /// [apps] приложений.
  bool allExcept;

  int apps;

  bool killSwitch;

  /// Блокировка нужна, но не действует: block_vpn_permission, block_vpn_revoked, block_tun_failed, block_plan_failed
  /// (docs/05-errors.md); null — всё в порядке.
  String? problem;
}

/// Применение новых настроек устройства работающим VPN (TayraVpnService, docs/07, «Лента в службе»).
class VpnSettingsApply {
  VpnSettingsApply({required this.atMillis, required this.result});

  /// Когда (мс эпохи): экран ждёт итог новее своего сохранения.
  int atMillis;

  /// applied — туннель перестроен без закрытия TUN; pending — VPN проверяет подключение, лента применится после;
  /// failed — не применилась, VPN отключился ([code]).
  String result;

  String? code;
}

/// Откуда служба берёт ленту: адрес ленты устройства (в нём токен — секрет), номер устройства, адреса подписок из
/// `GET /v1/config` и параметры запроса клиента API (docs/03-storage-and-secrets.md, «Лента в службе»).
class FeedSource {
  FeedSource({
    required this.configUrl,
    required this.deviceId,
    required this.subEndpoints,
    required this.userAgent,
    required this.timeoutSeconds,
    required this.primaryRetryMinutes,
  });

  String configUrl;
  int deviceId;
  List<String> subEndpoints;
  String userAgent;
  int timeoutSeconds;
  int primaryRetryMinutes;
}

/// Лента службы: тело как есть (null — ленты нет) и сведения о ней.
class FeedState {
  FeedState({required this.fromCache, required this.viaReserve});

  Uint8List? body;
  String? etag;

  /// Когда служба получила эту ленту, мс от эпохи.
  int? fetchedAtMillis;

  /// Панель в последнем запросе ленту не подтвердила (не ответила или отказала): показана сохранённая.
  bool fromCache;

  /// Код отказа последнего запроса ленты (network, http_*, response_invalid, feed_source_missing); null — ответила.
  String? errorCode;

  /// `Tayra-Client-Update` последнего ответа — минимальная сборка.
  int? clientUpdate;

  /// Последний ответ — с резервного адреса подписок.
  bool viaReserve;
}

/// Постоянная VPN глазами Android (`VpnService.isAlwaysOn`, `isLockdownEnabled`, Android 10+) — только про Tayra:
/// включена ли постоянная VPN у другого приложения и кого Android пускает мимо блокировки, приложению не узнать.
class LeakProtection {
  LeakProtection({required this.alwaysOn, required this.lockdown});

  /// Tayra выбрана постоянной VPN («Настройки → Сеть → VPN → Tayra → Постоянная VPN»).
  bool alwaysOn;

  /// Включено «Блокировать соединения без VPN» (действует только вместе с [alwaysOn]).
  bool lockdown;
}

/// Настройки службы :vpn, которые выбирает пользователь (локальные настройки интерфейса, docs/07): служба хранит их
/// сама — always-on и плитка поднимают её без интерфейса.
class ServiceSettings {
  ServiceSettings({
    required this.checksWhileAsleep,
    required this.logRetentionDays,
    required this.blockNotice,
    required this.blockChecks,
    required this.alwaysOnPause,
    required this.connectOnBoot,
  });

  /// `vpn_checks_while_asleep`: будильник раз в 15 мин будит телефон для проверки подключения (по умолчанию — нет).
  bool checksWhileAsleep;

  /// `log_retention_days`: записи журнала службы и журнала переключений старше стольких дней удаляются; 0 — «Не
  /// хранить» (по умолчанию для новых установок): журналы службы не пишутся на диск, только в её память.
  int logRetentionDays;

  /// `vpn_block_notice`: уведомление блокировки в обычном канале (по умолчанию — да); false — в беззвучном канале
  /// «Блокировка приложений (тихо)» (VpnNotifications.kt).
  bool blockNotice;

  /// `vpn_block_checks`: проверять, что блокирует сеть, когда вариант не отвечает (по умолчанию — да).
  bool blockChecks;

  /// `vpn_always_on_pause`: «Отключить» при постоянной VPN Android ставит VPN на паузу — интерфейс VPN остаётся без
  /// туннеля, и Android не показывает «Нет подключения к постоянной VPN» (по умолчанию — да; AlwaysOnHold.kt).
  bool alwaysOnPause;

  /// `vpn_connect_on_boot`: после включения телефона (BOOT_COMPLETED) служба подключает VPN, как «Подключить» (по
  /// умолчанию — нет; BootReceiver, AutoStart.kt). Замена «Постоянной VPN» Android, не мешающая другим VPN.
  bool connectOnBoot;
}

/// VPN-движок сборки (`Mobile.engines()` ядра, как строка `vpn service created: ... engines=[...]` журнала службы) —
/// для раздела «О приложении».
class VpnEngine {
  VpnEngine({required this.name, required this.version, required this.built});

  /// Имя адаптера ядра: `sing-box`, `xray`, `amneziawg` (адаптеры core/engine).
  String name;

  /// Закреплённая версия (core/engine/versions.go), как в журнале: `v1.14.3`.
  String version;

  /// Движок собран в эту сборку (false — заглушка без движка).
  bool built;
}

@HostApi()
abstract class VpnHostApi {
  /// Разрешение VPN (VpnService.prepare): true — выдано, false — пользователь отказал. Android 13+ — заодно
  /// разрешение на уведомления (переключения «Авто»; отказ не мешает VPN).
  @async
  bool requestPermission();

  /// Нужен ли системный запрос разрешения VPN (`VpnService.prepare(context) != null`): true — разрешения нет или его
  /// забрало другое VPN-приложение, [requestPermission] покажет системное окно; false — выдано, окна не будет.
  /// Интерфейс по нему решает, показывать ли пояснение перед системным окном (screens/vpn_permission_intro.dart).
  bool vpnPermissionNeeded();

  /// Источник ленты службе (при запуске и смене устройства); служба хранит его сама в Keystore своего процесса.
  void setFeedSource(FeedSource source);

  /// Выход из аккаунта или устройство удалено: служба удаляет источник и ленты и выключает VPN.
  void clearFeedSource();

  /// Перечитать ленту в службе (по ETag); ответ — лента службы после запроса (отказ — в [FeedState.errorCode]).
  @async
  FeedState refreshFeed();

  /// Запасной путь «Подключить» (docs/07, «Лента в службе»): служба ленту не получила, интерфейс взял её своим
  /// клиентом API и передаёт ей — служба проверяет и сохраняет её, как свою. Ответ — лента службы после этого (отказ —
  /// в [FeedState.errorCode]: response_invalid, feed_source_missing).
  @async
  FeedState handFeed(Uint8List body, String? etag);

  /// Отказ «Подключить» в интерфейсе до команды службе (код docs/05-errors.md): служба пишет его в журнал переключений.
  void recordConnectFailure(String code);

  /// Последняя лента, которую служба сообщила.
  FeedState feedState();

  /// «Подключить»: ленту и вход служба берёт сама (сохранённая лента, подбор «Авто», docs/07-configuration.md).
  void connect();

  void disconnect();

  VpnStatus status();

  /// Полный замер вариантов (открыта панель протоколов); итоги приходят в [VpnStatusListener.onStatus].
  void probeAll();

  /// «Вернуть»: на вариант до последнего перехода (служба сначала проверяет, что он отвечает).
  void revert();

  /// Журнал переключений, старые записи первыми.
  @async
  List<VpnSwitch> switchLog();

  /// Журнал службы :vpn и ядра (последние строки, старые первыми) — для выгрузки в поддержку. Срок в днях — читается
  /// из файла службы напрямую, без связи с ней: виден и когда служба не отвечает; строки старше [retentionDays] дней
  /// (`log_retention_days`) не выдаются, их число — первой строкой (удаляет их служба, docs/03). [retentionDays] 0
  /// («Не хранить») — журнал в памяти службы, его отдаёт она сама (нет связи — vpn_service_unavailable). Строки — без
  /// адресов и ключей; перед выгрузкой интерфейс чистит их ещё раз (redact.dart).
  @async
  List<String> serviceLog(int retentionDays);

  /// Итоги проверок блокировки, ждущие отчёта (старые первыми); служба удаляет их только после [ackBlockReports].
  @async
  List<VpnBlockReport> blockReports();

  /// Итоги [reportIds] поставлены в очередь отчётов интерфейса (или отброшены с причиной в журнале): служба их удаляет.
  void ackBlockReports(List<String> reportIds);

  /// Настройки службы (при запуске интерфейса и при изменении); служба сохраняет их и применяет сразу.
  void setServiceSettings(ServiceSettings settings);

  /// Постоянная VPN и «Блокировать соединения без VPN» (спрашивает службу: эти вызовы есть только у VpnService).
  /// Служба не отвечает или Android не ответил — FlutterError `vpn_service_unavailable`, интерфейс пишет «неизвестно».
  @async
  LeakProtection leakProtection();

  /// VPN-движки сборки и их версии — у службы :vpn (ядро загружено только в её процессе). Служба не отвечает —
  /// FlutterError `vpn_service_unavailable`; ядро не загрузилось — `core_unavailable` (причина — в журнале службы).
  @async
  List<VpnEngine> engines();

  /// Открытый ключ WireGuard/AmneziaWG устройства (base64). Пару создаёт и хранит служба :vpn (приватный ключ — в её
  /// хранилище, зашифрованном ключом Keystore, и никуда не передаётся); ключа нет или [rotate] — создаётся новая пара.
  /// Отказ — FlutterError с кодом (vpn_service_unavailable, wg_key_store_failed, docs/05-errors.md).
  @async
  String wgPublicKey(bool rotate);
}

@FlutterApi()
abstract class VpnStatusListener {
  void onStatus(VpnStatus status);

  /// Новая лента службы (получена в фоне, по просьбе интерфейса или при привязке).
  void onFeed(FeedState feed);
}
