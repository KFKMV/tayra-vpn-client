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

/// Что приложению нужно от Android, кроме VPN-службы: идентификатор и модель устройства, ссылки App Link кабинета,
/// браузер (кабинет — Trusted Web Activity, остальное — Custom Tabs), «Поделиться» и установленные приложения. В тестах —
/// заглушка.
abstract interface class PlatformBridge {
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

  /// «Поделиться» текстовым файлом [name] (журнал для поддержки).
  Future<void> shareTextFile(String name, String text);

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
  Future<void> shareTextFile(String name, String text) async {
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
      _log.error('share failed', e);
      throw PlatformCommandError('share_unavailable', e.message ?? 'share');
    }
    _log.info('log file shared: ${r.status.name}');
  }
}
