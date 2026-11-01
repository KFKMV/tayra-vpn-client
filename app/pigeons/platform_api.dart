// Мост Pigeon «платформа» (процесс приложения, MainActivity): постоянный идентификатор устройства и модель телефона
// для пробного периода и имени устройства, ссылки App Link кабинета (/app-return/*), которыми система открыла
// приложение, названия стран на языке интерфейса, установленные приложения и их значки (настройка «Список приложений»),
// оптимизация батареи и системные экраны батареи и VPN («Работа в фоне», «Защита от утечек»), «Частный DNS» системы
// и проверка локальной сети («Проверка подключения»), обновление приложения
// (UpdateHostApi: ABI устройства, папка загрузок, сверка APK, PackageInstaller), запросы мимо VPN (DirectHttpHostApi:
// запасной путь API и списка версий, docs/07), кабинет в Trusted Web Activity (CabinetHostApi, docs/07). Отдельно от
// vpn_api.dart: VPN-служба тут ни при чём. После правки:
//   cd app && dart run pigeon --input pigeons/platform_api.dart
// CI проверяет, что сгенерированные файлы совпадают с этим описанием (docs/04-build-and-release.md).
import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/platform/platform_api.g.dart',
    dartPackageName: 'tayra_vpn',
    kotlinOut: 'android/app/src/main/kotlin/com/tayravpn/app/platform/PlatformApi.g.kt',
    kotlinOptions: KotlinOptions(package: 'com.tayravpn.app.platform'),
    copyrightHeader: 'pigeons/copyright.txt',
  ),
)
/// Устройство для панели.
class DeviceIdentity {
  DeviceIdentity({required this.deviceId, required this.model});

  /// `Settings.Secure.ANDROID_ID` (64 бита hex; свой у каждого приложения и пользователя телефона): один пробный период
  /// на устройство (`device_id` у POST /v1/trial, заголовок Tayra-Device-Id). Панель хранит только HMAC.
  String deviceId;

  /// Имя устройства по умолчанию: производитель и модель («Google Pixel 8»), пользователь может изменить.
  String model;
}

/// Установленное приложение для выбора в настройке устройства `apps` (VPN-system docs/04, «Приложения»).
class InstalledApp {
  InstalledApp({
    required this.packageName,
    required this.label,
    required this.system,
    required this.launcher,
  });

  /// Пакет Android (`org.telegram.messenger`) — это и сохраняется в настройке.
  String packageName;

  /// Название на языке системы (`ApplicationInfo.loadLabel`); названия нет — пакет.
  String label;

  /// Системное приложение (FLAG_SYSTEM), которое не обновлялось из магазина (нет FLAG_UPDATED_SYSTEM_APP).
  bool system;

  /// Есть значок в списке приложений телефона (активность MAIN/LAUNCHER).
  bool launcher;
}

/// Ответ [PlatformHostApi.installedApps].
class InstalledApps {
  InstalledApps({required this.ownPackage, required this.apps});

  /// Пакет самого приложения: в [apps] его нет (он всегда в VPN — TayraVpnService.appsFor), интерфейс узнаёт его в уже
  /// сохранённом списке.
  String ownPackage;

  /// Приложения, видимые приложению (манифест: `<queries>` MAIN/LAUNCHER, без QUERY_ALL_PACKAGES), по названию.
  List<InstalledApp> apps;
}

/// Энергосбережение для экрана «Работа в фоне» (docs/07, «Doze и батарея»).
class BatteryStatus {
  BatteryStatus({
    required this.ignoringOptimizations,
    required this.samsung,
    required this.powerSaveMode,
  });

  /// `PowerManager.isIgnoringBatteryOptimizations`: Tayra исключена из оптимизации батареи.
  bool ignoringOptimizations;

  /// Телефон Samsung (`Build.MANUFACTURER`): у него свои списки «Приложения в режиме сна» поверх Android.
  bool samsung;

  /// Включён режим энергосбережения Android (`PowerManager.isPowerSaveMode`).
  bool powerSaveMode;
}

/// «Частный DNS» Android (DNS-over-TLS системы) на сети по умолчанию — при поднятом VPN это сеть VPN
/// (`LinkProperties.privateDnsServerName`, `isPrivateDnsActive`; «Проверка подключения», docs/07).
class PrivateDnsStatus {
  PrivateDnsStatus({required this.mode, this.serverName});

  /// `strict` — задан сервер (режим «Имя хоста»): имена разрешает он, а не резолвер VPN; `opportunistic` — DoT
  /// используется автоматически; `none` — не используется («Выключено» или «Автоматически» без DoT); `unknown` — сети
  /// по умолчанию нет.
  String mode;

  /// Имя сервера в режиме `strict`; иначе null. В журнал не пишется — только режим.
  String? serverName;
}

/// Проверка локальной сети («Проверка подключения», пункт «Локальная сеть»; docs/07): TCP-подключение к шлюзу Wi-Fi
/// (или Ethernet) обычным сокетом — так, как его открыло бы любое приложение в VPN: пакет Tayra всегда в VPN.
/// Подключение считается дошедшим, только если шлюз прислал хоть один байт ответа на запрос `HEAD / HTTP/1.0`: TUN
/// ядра сам завершает рукопожатие TCP и закрывает соединение, когда нода его отклонила, поэтому «подключилось» ещё не
/// значит «дошло». Адрес шлюза не покидает Kotlin: ни в ответе, ни в журнале его нет.
class LanProbe {
  LanProbe({required this.outcome, required this.network, required this.ports});

  /// `answered` — шлюз ответил на одном из портов; `no_answer` — ни на одном; `no_lan` — у телефона нет сети Wi-Fi или
  /// Ethernet под VPN (только мобильная — локальной сети нет); `no_gateway` — у такой сети нет шлюза с частным
  /// адресом IPv4.
  String outcome;

  /// Сеть, чей шлюз проверялся: `wifi`, `ethernet`; `none` — при `no_lan`.
  String network;

  /// Итог по портам для журнала, без адреса: `80 answered`, `443 closed after connect`, `80 refused`, `443 timeout`,
  /// `80 failed (SocketException)`.
  List<String> ports;
}

@HostApi()
abstract class PlatformHostApi {
  DeviceIdentity identity();

  /// Ссылка App Link, которой система запустила приложение; null — обычный запуск. Отдаётся один раз.
  String? takeLaunchLink();

  /// Названия стран (ISO 3166-1 alpha-2) на языке [lang] из данных ICU системы, как Intl.DisplayNames у кабинета.
  /// Названия нет — кода нет в ответе (интерфейс показывает код и пишет в журнал). В фоновом потоке: первое обращение
  /// к данным ICU языка читает их с диска, а главный поток Android нужен Flutter для касаний и кадров (docs/07,
  /// «Зависания интерфейса»).
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Map<String, String> countryNames(List<String> codes, String lang);

  /// Следить за главным потоком Android, пока активность на экране (docs/07, «Зависания интерфейса»): задача раз в
  /// [tickMs] мс; опоздала на [thresholdMs] мс и больше — поток был занят, длительность приходит в
  /// [UiStallListener.onMainThreadStall]. Значения задаёт интерфейс (одни на Dart и Kotlin) и пишет их в журнал.
  void watchMainThread(int tickMs, int thresholdMs);

  /// Установленные приложения (все видимые, и системные — фильтр «Показать системные» у интерфейса). Отказ
  /// PackageManager — ошибка `apps_list_unavailable`. В фоновом потоке: на телефоне с сотнями приложений это долго.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  InstalledApps installedApps();

  BatteryStatus batteryStatus();

  /// Системное окно «Разрешить приложению работать в фоне?» (`ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`) — только
  /// по кнопке после объяснения на экране. Не открылось — `battery_settings_unavailable`.
  void requestIgnoreBatteryOptimizations();

  /// Настройки батареи для Tayra: Samsung — экран батареи «Обслуживание устройства» (там «Приложения в режиме сна»),
  /// иначе или он не открылся — сведения о приложении (`ACTION_APPLICATION_DETAILS_SETTINGS`, раздел «Батарея»).
  /// Ответ — что открыто: `samsung_battery` или `app_details`. Ничего не открылось — `battery_settings_unavailable`.
  String openBatterySettings();

  /// Системные настройки VPN (`Settings.ACTION_VPN_SETTINGS`). Не открылись — `vpn_settings_unavailable`.
  void openVpnSettings();

  /// «Частный DNS» на сети по умолчанию ([PrivateDnsStatus]).
  PrivateDnsStatus privateDns();

  /// Значок приложения [packageName] — PNG [sizePx]×[sizePx]; null — пакета нет или значок не нарисовать (строка в
  /// журнале Android), интерфейс показывает общий значок.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  Uint8List? appIcon(String packageName, int sizePx);

  /// Проверка локальной сети ([LanProbe]): порты [ports] по очереди, на каждый — подключение и ответ не дольше
  /// [timeoutMs]. В фоновом потоке: ожидание ответа — секунды. Сбой ConnectivityManager — `lan_check_unavailable`.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  LanProbe lanProbe(List<int> ports, int timeoutMs);
}

/// Цвета вкладки кабинета — из темы приложения (тёмная или светлая, как сейчас в приложении): строка состояния, панель
/// навигации и цветовая схема Chrome совпадают с приложением (docs/01, «Кабинет из приложения»).
class CabinetStyle {
  CabinetStyle({
    required this.dark,
    required this.toolbarColor,
    required this.navigationBarColor,
  });

  /// Тёмная тема приложения: Chrome показывает вкладку в тёмной схеме (`COLOR_SCHEME_DARK`).
  bool dark;

  /// Цвет строки состояния (у Custom Tab — и панели инструментов), ARGB.
  int toolbarColor;

  /// Цвет панели навигации, ARGB.
  int navigationBarColor;
}

/// Как открылся кабинет ([CabinetHostApi.openCabinet]).
class CabinetOpened {
  CabinetOpened({required this.mode, this.browser, this.reason});

  /// `twa` — Trusted Web Activity (Chrome без строки адреса: связь сайта с приложением подтверждена по
  /// /.well-known/assetlinks.json); `custom_tab` — явный запасной путь, Custom Tab со строкой адреса; `none` — браузера
  /// с Custom Tabs нет, ничего не открыто: интерфейс открывает адрес как раньше (url_launcher).
  String mode;

  /// Пакет браузера, в котором открыт кабинет (у `none` — null).
  String? browser;

  /// Почему не TWA — для журнала (у `twa` — null).
  String? reason;
}

/// Кабинет из приложения (docs/01, «Кабинет из приложения»; docs/07, «Кабинет: TWA и Custom Tab»): одноразовая ссылка
/// кабинета открывается в задаче приложения поверх его экрана, «назад» возвращает туда же.
@HostApi()
abstract class CabinetHostApi {
  /// Открыть [url] (адрес кабинета, origin `cabinet_url`): браузер с поддержкой TWA и подтверждённая связь origin с
  /// приложением (`validateRelationship`, `handle_all_urls`) — TWA; иначе — Custom Tab с причиной в ответе. Отказ
  /// запуска — ошибка `browser_unavailable`.
  @async
  CabinetOpened openCabinet(String url, CabinetStyle style);
}

/// Запрос мимо VPN (docs/07, «API мимо VPN»): тот же запрос к API или к списку версий, что не прошёл через туннель.
/// Адрес и заголовки (там токен сессии) в журнал не пишутся ни здесь, ни в Kotlin.
class DirectHttpRequest {
  DirectHttpRequest({
    required this.method,
    required this.url,
    required this.headers,
    this.body,
    required this.timeoutMs,
    required this.followRedirects,
    required this.maxBytes,
  });

  /// GET, POST, PUT, PATCH, DELETE.
  String method;

  /// Только `https` (иначе `direct_invalid`).
  String url;
  Map<String, String> headers;
  Uint8List? body;

  /// Ожидание соединения и ответа (connectTimeout и readTimeout), мс.
  int timeoutMs;
  bool followRedirects;

  /// Предел тела ответа: больше — `direct_unreached`.
  int maxBytes;
}

/// Ответ адреса мимо VPN: статус, заголовки (имена строчными, повторы — через «, »), тело.
class DirectHttpResponse {
  DirectHttpResponse({
    required this.status,
    required this.headers,
    required this.body,
    required this.network,
  });

  int status;
  Map<String, String> headers;
  Uint8List body;

  /// Тип сети, через которую ушёл запрос: `wifi`, `cellular`, `ethernet`, `other` — для журнала.
  String network;
}

/// Запросы мимо VPN через сеть телефона под туннелем (`Network.openConnection`, как лента службы `:vpn`). Свой пакет
/// приложения — владелец VPN: ему Android разрешает сокеты в сети под туннелем и при «Блокировать соединения без VPN».
/// Отказы — FlutterError: `direct_no_network` — сети без VPN нет; `direct_timeout` — нет ответа за `timeoutMs`;
/// `direct_unreached` — адрес не ответил (отказ соединения, DNS, TLS; текст без адреса); `direct_invalid` — не https или
/// метод не поддерживается.
@HostApi()
abstract class DirectHttpHostApi {
  @async
  DirectHttpResponse send(DirectHttpRequest request);
}

/// Скачанный APK и установленное приложение глазами PackageManager (обновление, docs/07, «Обновления»): интерфейс
/// сверяет их со списком версий (lib/src/update/apk_check.dart).
class ApkInspection {
  ApkInspection({
    required this.packageName,
    required this.versionName,
    required this.versionCode,
    required this.certSha256,
    required this.installedPackage,
    required this.installedVersionCode,
    required this.installedCertSha256,
  });

  /// Из `getPackageArchiveInfo(path, GET_SIGNING_CERTIFICATES)`.
  String packageName;
  String versionName;

  /// `longVersionCode` APK (у APK по ABI — 1000 × номер ABI + номер сборки).
  int versionCode;

  /// SHA-256 сертификатов подписи APK (`SigningInfo.apkContentsSigners`), hex в нижнем регистре; Android не прочитал —
  /// пусто.
  List<String> certSha256;

  /// Установленное приложение (`getPackageInfo(своё имя пакета, GET_SIGNING_CERTIFICATES)`).
  String installedPackage;
  int installedVersionCode;
  List<String> installedCertSha256;
}

/// Итог сессии PackageInstaller (BroadcastReceiver по PendingIntent сессии).
class InstallResult {
  InstallResult({required this.sessionId, required this.code, this.message});

  int sessionId;

  /// `success`, `pending_user_action` (Android показывает окно подтверждения) или код ошибки `update_install_*`
  /// (docs/05-errors.md, «Обновления»).
  String code;

  /// `EXTRA_STATUS_MESSAGE` установщика — для журнала.
  String? message;
}

/// Обновление приложения (lib/src/update/update_platform.dart). Отказы — FlutterError с кодом docs/05-errors.md.
@HostApi()
abstract class UpdateHostApi {
  /// `Build.SUPPORTED_ABIS` — лучший ABI первым.
  List<String> deviceAbis();

  /// Папка загрузок обновления в кэше приложения (`cacheDir/updates`, создаётся); только из неё [installApk] ставит.
  String updateDir();

  /// Пакет, версия и сертификаты APK [path] и установленного приложения. Android не прочитал APK — `update_apk_invalid`.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  ApkInspection inspectApk(String path);

  /// Разрешена ли приложению «Установка неизвестных приложений» (`canRequestPackageInstalls`).
  bool canInstallPackages();

  /// Системный экран этого разрешения для нашего пакета (`ACTION_MANAGE_UNKNOWN_APP_SOURCES`). Не открылся —
  /// `update_settings_unavailable`.
  void openInstallSettings();

  /// Сессия PackageInstaller с APK [path]: номер сессии; итог — [UpdateInstallListener.onInstallResult]. Отказ до
  /// фиксации сессии — `update_install_failed`, файл не из [updateDir] — `update_apk_invalid`. До фиксации сессии
  /// записывается отметка обновления (`noBackupFilesDir/update/pending.json`): своя версия и [reconnectVpn] — поднять ли
  /// VPN после установки (VPN включён и настройка `update_reconnect_vpn`); её читает PackageReplacedReceiver на
  /// MY_PACKAGE_REPLACED. Отметку не записать — `update_storage_failed`, установки нет.
  @TaskQueue(type: TaskQueueType.serialBackgroundThread)
  int installApk(String path, bool reconnectVpn);
}

@FlutterApi()
abstract class UpdateInstallListener {
  /// Итог установки (и `pending_user_action`, когда Android показал окно подтверждения).
  void onInstallResult(InstallResult result);
}

@FlutterApi()
abstract class UiStallListener {
  /// Главный поток Android был занят [millis] мс подряд (не меньше порога [PlatformHostApi.watchMainThread]): пока он
  /// занят, Flutter не получает касаний и сигналов кадров. Приходит, когда поток освободился.
  void onMainThreadStall(int millis);
}

@FlutterApi()
abstract class AppLinkListener {
  /// Ссылка App Link, пришедшая в работающее приложение (onNewIntent).
  void onAppLink(String url);
}
