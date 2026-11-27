import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:share_plus/share_plus.dart';
import 'package:url_launcher/url_launcher.dart';

import '../log.dart';
import 'platform_api.g.dart';

export 'platform_api.g.dart'
    show
        BatteryStatus,
        CabinetOpened,
        CabinetStyle,
        DeviceIdentity,
        InstalledApp,
        InstalledApps,
        LanProbe,
        PrivateDnsStatus;

/// Что есть у платформы из того, что приложение умеет на Android (docs/08, «Интерфейс на Windows»). Функции, которых у
/// платформы нет, экраны скрывают или показывают недоступными с причиной — а не вызывают, чтобы получить отказ. Набор
/// задаёт сама платформа ([PlatformBridge.features]), значений по умолчанию нет.
class PlatformFeatures {
  const PlatformFeatures({
    required this.name,
    required this.appLinks,
    required this.perAppRules,
    required this.alwaysOnVpn,
    required this.batterySettings,
    required this.apkUpdates,
    required this.connectionCheck,
    required this.connectOnBoot,
    required this.feedHandover,
    required this.serviceSettings,
    required this.switchLog,
    required this.probes,
    required this.desktopShell,
    required this.botDeviceModelName,
    required this.hiddenDeviceSettings,
    required this.blockReports,
  });

  /// Для журнала: android, windows.
  final String name;

  /// Ответы кабинета ссылкой App Link (`/app-return/*`): вход через Telegram-виджет и Google, возврат после оплаты. На
  /// Windows — нет: своя схема ссылок регистрируется установщиком (W4).
  final bool appLinks;

  /// Правила приложений настроек устройства (пакеты Android: через VPN, напрямую, без интернета, скрыть VPN). На
  /// Windows VPN — для всего компьютера.
  final bool perAppRules;

  /// Постоянная VPN Android и её пауза («Защита от утечек», предупреждение перед «Отключить»). На Windows утечки
  /// закрывает kill switch службы.
  final bool alwaysOnVpn;

  /// Оптимизация батареи и «Работа в фоне».
  final bool batterySettings;

  /// Обновление APK по подписанному списку версий (и «Подключать VPN после обновления»). На Windows обновление делает
  /// служба (W4, UpdateController.service), VPN после него она возвращает сама.
  final bool apkUpdates;

  /// «Проверка подключения» (частный DNS, локальная сеть и проверки службы Android). На Windows — в плане.
  final bool connectionCheck;

  /// «Подключаться при включении телефона» (Android, BootReceiver) или «Подключать VPN при включении компьютера»
  /// (Windows: служба TayraVpn сама при первом своём запуске после включения Windows, `boot.connect`).
  final bool connectOnBoot;

  /// Запасной путь «лента через интерфейс» (служба Android принимает ленту от интерфейса). Служба Windows ленту от
  /// интерфейса не принимает (docs/08, «Канал»).
  final bool feedHandover;

  /// Служба Android: все настройки службы из локальных настроек действуют (`vpn_checks_while_asleep` и др.) и есть
  /// старая запись ленты интерфейса (до 25.10.2026), которую нужно удалить. Служба Windows берёт из настроек только
  /// `log_retention_days` и `vpn_connect_on_boot` (PipeVpnBridge.setServiceSettings), ленты у интерфейса не было.
  final bool serviceSettings;

  /// Журнал переключений службы («Авто» Android).
  final bool switchLog;

  /// Замер протоколов места по запросу (панель протоколов, `probeAll`). Служба Windows замеряет только при подключении.
  final bool probes;

  /// Оболочка компьютера (W3): трей, закрытие окна в трей, запуск при входе в Windows, уведомления Windows
  /// (platform/windows/windows_shell.dart).
  final bool desktopShell;

  /// Устройство из упаковки входа через бота получает имя модели этого устройства, когда панель снова доступна
  /// (решение владельца 02.11.2026 для Windows: бот модели компьютера не знает и называет устройство «Android»;
  /// AccountController, `_renameBotDevice`). Android — как раньше: имя от бота.
  final bool botDeviceModelName;

  /// Настройки устройства с панели, которых на этой платформе нет смысла показывать (решение владельца 03.11.2026):
  /// на Windows — «Протокол» (выбирается на главном экране), «Отчёты о блокировках», «Мгновенные обновления» и «…через
  /// Google» (только служба Android). Экран настроек устройства их не показывает и пишет это в журнал один раз; значения
  /// на панели не меняются.
  final Set<String> hiddenDeviceSettings;

  /// Проверки блокировок службы и их итоги для отчётов на панель (`blockReports`, S10; reports/block_report_intake.dart).
  /// У службы Windows проверок блокировок нет (в плане, docs/08): итоги у неё не запрашиваются, строка журнала — один
  /// раз за запуск приложения.
  final bool blockReports;

  static const android = PlatformFeatures(
    name: 'android',
    appLinks: true,
    perAppRules: true,
    alwaysOnVpn: true,
    batterySettings: true,
    apkUpdates: true,
    connectionCheck: true,
    connectOnBoot: true,
    feedHandover: true,
    serviceSettings: true,
    switchLog: true,
    probes: true,
    desktopShell: false,
    botDeviceModelName: false,
    hiddenDeviceSettings: {},
    blockReports: true,
  );

  static const windows = PlatformFeatures(
    name: 'windows',
    appLinks: false,
    perAppRules: false,
    alwaysOnVpn: false,
    batterySettings: false,
    apkUpdates: false,
    connectionCheck: false,
    connectOnBoot: true,
    feedHandover: false,
    serviceSettings: false,
    switchLog: false,
    probes: false,
    desktopShell: true,
    botDeviceModelName: true,
    hiddenDeviceSettings: {
      'protocol',
      'block_reports',
      'instant_updates',
      'push_updates',
    },
    blockReports: false,
  );
}

/// Что приложению нужно от платформы, кроме VPN-службы: идентификатор и модель устройства, ссылки App Link кабинета,
/// браузер (Android: кабинет — Trusted Web Activity, остальное — Custom Tabs; Windows — браузер по умолчанию),
/// «Поделиться», установленные приложения и системные экраны Android. В тестах — заглушка.
abstract interface class PlatformBridge {
  /// Что есть у этой платформы ([PlatformFeatures]).
  PlatformFeatures get features;

  /// ANDROID_ID и «Производитель Модель». Отказ — [PlatformCommandError] с кодом `device_id_unavailable`.
  Future<DeviceIdentity> identity();

  /// Ссылка App Link, которой система запустила приложение (один раз); null — её нет.
  Future<String?> takeLaunchLink();

  /// Ссылки App Link, пришедшие в работающее приложение.
  Stream<String> get appLinks;

  /// Мост входа, Google и другие адреса не кабинета — в Custom Tab (браузер поверх приложения со строкой адреса,
  /// cookie браузера, без WebView).
  Future<void> openInBrowser(Uri url);

  /// Адрес кабинета (origin `cabinet_url`) — в Trusted Web Activity: вкладка браузера без строки адреса в задаче
  /// приложения, цвета — [style]. Запасные пути — в ответе ([CabinetOpened.mode], [CabinetOpened.reason]): `custom_tab`
  /// — открыт Custom Tab; `none` — браузера с Custom Tabs нет, ничего не открыто (docs/07, «Кабинет: TWA и Custom
  /// Tab»). Отказ запуска — [PlatformCommandError] `browser_unavailable`.
  Future<CabinetOpened> openCabinetTab(Uri url, CabinetStyle style);

  /// t.me, mailto: и страница загрузки — в своём приложении (Telegram, почта) или браузере.
  Future<void> openExternal(Uri url);

  /// Журнал для поддержки текстовым файлом [name]: Android — окно «Поделиться»; Windows — окно «Сохранить как» (место
  /// выбирает пользователь, решение 05.11.2026). Ответ — полный путь сохранённого файла или null (файл передан окну
  /// «Поделиться» или окно сохранения закрыто). Отказ — [PlatformCommandError] `share_unavailable` или
  /// `save_unavailable`.
  Future<String?> shareTextFile(String name, String text);

  /// Названия стран на языке [lang]; кода, которого система не знает, в ответе нет.
  Future<Map<String, String>> countryNames(List<String> codes, String lang);

  /// Установленные приложения для настройки «Список приложений» — все видимые, и системные (отбор «Показать
  /// системные» — у экрана), без самого приложения. Отказ — [PlatformCommandError] `apps_list_unavailable`.
  Future<InstalledApps> installedApps();

  /// Значок приложения — PNG [sizePx]×[sizePx]; null — значка нет (экран показывает общий).
  Future<Uint8List?> appIcon(String packageName, int sizePx);

  /// Оптимизация батареи для Tayra, Samsung ли телефон, режим энергосбережения. Отказ — [PlatformCommandError]
  /// `battery_settings_unavailable`.
  Future<BatteryStatus> batteryStatus();

  /// Системное окно «Разрешить работу в фоне?» — только по кнопке после объяснения. Отказ —
  /// `battery_settings_unavailable`.
  Future<void> requestIgnoreBatteryOptimizations();

  /// Настройки батареи для Tayra; ответ — что открыто: `samsung_battery` или `app_details`. Отказ —
  /// `battery_settings_unavailable`.
  Future<String> openBatterySettings();

  /// Системные настройки VPN. Отказ — `vpn_settings_unavailable`.
  Future<void> openVpnSettings();

  /// «Частный DNS» Android на сети по умолчанию («Проверка подключения»). Отказ — `private_dns_unavailable`.
  Future<PrivateDnsStatus> privateDns();

  /// Проверка локальной сети («Проверка подключения»): шлюз Wi-Fi под VPN, порты [ports], на каждый не дольше
  /// [timeoutMs] (pigeons/platform_api.dart, LanProbe). Отказ — `lan_check_unavailable`.
  Future<LanProbe> lanProbe(List<int> ports, int timeoutMs);
}

/// Отказ платформы: код (docs/05-errors.md) и текст для журнала.
class PlatformCommandError implements Exception {
  PlatformCommandError(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'PlatformCommandError($code): $message';
}

/// Android: мост Pigeon (pigeons/platform_api.dart), url_launcher и share_plus.
class AndroidPlatform implements PlatformBridge, AppLinkListener {
  AndroidPlatform(this._log) {
    AppLinkListener.setUp(this);
  }

  final AppLog _log;
  final _api = PlatformHostApi();
  final _cabinet = CabinetHostApi();
  final _links = StreamController<String>.broadcast();

  @override
  PlatformFeatures get features => PlatformFeatures.android;

  @override
  void onAppLink(String url) => _links.add(url);

  @override
  Stream<String> get appLinks => _links.stream;

  @override
  Future<DeviceIdentity> identity() async {
    try {
      return await _api.identity();
    } on PlatformException catch (e) {
      _log.error('device identity is not available', e);
      throw PlatformCommandError(e.code, e.message ?? 'identity');
    }
  }

  @override
  Future<String?> takeLaunchLink() async {
    try {
      return await _api.takeLaunchLink();
    } on PlatformException catch (e) {
      _log.error('launch link is not readable', e);
      throw PlatformCommandError(e.code, e.message ?? 'takeLaunchLink');
    }
  }

  @override
  Future<void> openInBrowser(Uri url) =>
      _launch(url, LaunchMode.inAppBrowserView);

  @override
  Future<CabinetOpened> openCabinetTab(Uri url, CabinetStyle style) async {
    try {
      return await _cabinet.openCabinet(url.toString(), style);
    } on PlatformException catch (e) {
      // В журнал — только схема и хост: во фрагменте адреса одноразовый код (handoff).
      _log.error('cannot open the cabinet ${url.scheme}://${url.host}', e);
      throw PlatformCommandError(
        'browser_unavailable',
        e.message ?? 'openCabinet',
      );
    }
  }

  @override
  Future<void> openExternal(Uri url) =>
      _launch(url, LaunchMode.externalApplication);

  Future<void> _launch(Uri url, LaunchMode mode) async {
    final bool ok;
    try {
      ok = await launchUrl(url, mode: mode);
    } on PlatformException catch (e) {
      // В журнал — только схема и хост: в адресе бывает одноразовый код (handoff) или код привязки.
      _log.error('cannot open ${url.scheme}://${url.host} (${mode.name})', e);
      throw PlatformCommandError('browser_unavailable', e.message ?? 'launch');
    }
    if (!ok) {
      _log.warn('no app opened ${url.scheme}://${url.host} (${mode.name})');
      throw PlatformCommandError(
        'browser_unavailable',
        'no app to open ${url.scheme}://${url.host}',
      );
    }
  }

  @override
  Future<Map<String, String>> countryNames(
    List<String> codes,
    String lang,
  ) async {
    try {
      return await _api.countryNames(codes, lang);
    } on PlatformException catch (e) {
      _log.error('country names are not available', e);
      throw PlatformCommandError(e.code, e.message ?? 'countryNames');
    }
  }

  @override
  Future<InstalledApps> installedApps() async {
    try {
      final r = await _api.installedApps();
      _log.info(
        'installed apps: ${r.apps.length} visible, ${r.apps.where((x) => x.system).length} system',
      );
      return r;
    } on PlatformException catch (e) {
      _log.error('installed apps are not available', e);
      // Любой отказ (и сбой канала Pigeon) — один код для текста пользователю; исходный код — в сообщении.
      throw PlatformCommandError(
        'apps_list_unavailable',
        '${e.code}: ${e.message ?? 'installedApps'}',
      );
    }
  }

  @override
  Future<Uint8List?> appIcon(String packageName, int sizePx) async {
    try {
      return await _api.appIcon(packageName, sizePx);
    } on PlatformException catch (e) {
      // Имя пакета в журнал не пишется (данные пользователя). Значок не обязателен: экран показывает общий.
      _log.warn(
        'app icon is not available (${e.code}): a generic icon is shown',
      );
      return null;
    }
  }

  @override
  Future<BatteryStatus> batteryStatus() => _settingsCall(
    'battery status',
    'battery_settings_unavailable',
    _api.batteryStatus,
  );

  @override
  Future<void> requestIgnoreBatteryOptimizations() => _settingsCall(
    'battery optimization request',
    'battery_settings_unavailable',
    _api.requestIgnoreBatteryOptimizations,
  );

  @override
  Future<String> openBatterySettings() async {
    final opened = await _settingsCall(
      'battery settings',
      'battery_settings_unavailable',
      _api.openBatterySettings,
    );
    _log.info('battery settings opened: $opened');
    return opened;
  }

  @override
  Future<void> openVpnSettings() => _settingsCall(
    'vpn settings',
    'vpn_settings_unavailable',
    _api.openVpnSettings,
  );

  @override
  Future<PrivateDnsStatus> privateDns() => _settingsCall(
    'private dns status',
    'private_dns_unavailable',
    _api.privateDns,
  );

  @override
  Future<LanProbe> lanProbe(List<int> ports, int timeoutMs) => _settingsCall(
    'lan probe',
    'lan_check_unavailable',
    () => _api.lanProbe(ports, timeoutMs),
  );

  /// Вызов системных настроек: любой отказ (и сбой канала Pigeon) — один код [code] для текста пользователю,
  /// исходный код — в сообщении и журнале.
  Future<T> _settingsCall<T>(
    String what,
    String code,
    Future<T> Function() f,
  ) async {
    try {
      return await f();
    } on PlatformException catch (e) {
      _log.error('$what is not available', e);
      throw PlatformCommandError(code, '${e.code}: ${e.message ?? what}');
    }
  }

  @override
  Future<String?> shareTextFile(String name, String text) async {
    await shareTextFileWith(_log, name, text);
    return null;
  }
}

/// «Поделиться» текстовым файлом (share_plus: окно «Поделиться» Android). Отказ — `share_unavailable`.
Future<void> shareTextFileWith(AppLog log, String name, String text) async {
  final file = XFile.fromData(
    utf8.encode(text),
    mimeType: 'text/plain',
    name: name,
  );
  final ShareResult r;
  try {
    r = await SharePlus.instance.share(
      ShareParams(files: [file], fileNameOverrides: [name]),
    );
  } on PlatformException catch (e) {
    log.error('share failed', e);
    throw PlatformCommandError('share_unavailable', e.message ?? 'share');
  }
  log.info('log file shared: ${r.status.name}');
}
