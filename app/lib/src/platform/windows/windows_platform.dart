import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../log.dart';
import '../platform.dart';
import 'country_names.dart';
import 'ipc.dart';
import 'pipe_vpn_bridge.dart';

/// [PlatformBridge] Windows (docs/08, «Интерфейс на Windows»): идентификатор устройства — от службы (`device.id`), браузер
/// и ссылки — url_launcher (ShellExecuteW из процесса интерфейса: без rundll32 и других LOLBAS, docs/08, «Процессы и
/// права»), названия стран — ICU Windows без сети, «Поделиться» — окно «Поделиться» Windows (share_plus). Ссылок App
/// Link нет (своя схема ссылок — установщик, W4): входа через Telegram-виджет и Google, возврата после оплаты по ссылке
/// на Windows нет, экраны их не показывают ([PlatformFeatures.windows]). Системные экраны Android (батарея, VPN, частный
/// DNS, локальная сеть, список приложений) — отказ `not_supported_on_windows`: экраны их не вызывают.
class WindowsPlatform implements PlatformBridge {
  WindowsPlatform(this._log, this._service) {
    _log.info(
      'platform: windows (no app links: telegram widget and google sign-in, payment return by link are not offered; '
      'android system screens are hidden)',
    );
  }

  final AppLog _log;
  final PipeVpnBridge _service;

  /// Канал службы TayraVpn — для оболочки Windows ([WindowsShell.watchBootConnect]).
  PipeVpnBridge get service => _service;

  @override
  PlatformFeatures get features => PlatformFeatures.windows;

  @override
  Future<DeviceIdentity> identity() async {
    try {
      return await _service.deviceIdentity();
    } on PlatformException catch (e) {
      _log.error('device identity is not available from the vpn service', e);
      throw PlatformCommandError(e.code, e.message ?? 'device.id');
    }
  }

  /// Ссылок App Link на Windows нет: запуск — всегда обычный.
  @override
  Future<String?> takeLaunchLink() async => null;

  @override
  Stream<String> get appLinks => const Stream.empty();

  @override
  Future<void> openInBrowser(Uri url) => _launch(url);

  /// Кабинет — в браузере по умолчанию (Trusted Web Activity есть только на Android): ответ `browser`.
  @override
  Future<CabinetOpened> openCabinetTab(Uri url, CabinetStyle style) async {
    await _launch(url);
    return CabinetOpened(
      mode: 'browser',
      reason: 'windows: the default browser',
    );
  }

  @override
  Future<void> openExternal(Uri url) => _launch(url);

  /// Браузер или приложение ссылки (t.me, mailto:) — url_launcher, на Windows это ShellExecuteW «open».
  Future<void> _launch(Uri url) async {
    final bool ok;
    try {
      ok = await launchUrl(url, mode: LaunchMode.externalApplication);
    } on PlatformException catch (e) {
      // В журнал — только схема и хост: в адресе бывает одноразовый код (handoff) или код привязки.
      _log.error('cannot open ${url.scheme}://${url.host}', e);
      throw PlatformCommandError('browser_unavailable', e.message ?? 'launch');
    }
    if (!ok) {
      _log.warn('no app opened ${url.scheme}://${url.host}');
      throw PlatformCommandError(
        'browser_unavailable',
        'no app to open ${url.scheme}://${url.host}',
      );
    }
  }

  /// Журнал — файлом в «Загрузки» пользователя (FOLDERID_Downloads через path_provider): окно «Поделиться» Windows
  /// файл из памяти не принимает («Не удалось показать все способы», проверка владельца 03.11.2026). Файл с тем же
  /// именем перезаписывается — это тот же журнал той же версии. Отказ — `save_unavailable` со строкой в журнале.
  @override
  Future<String?> shareTextFile(String name, String text) async {
    try {
      final dir = await getDownloadsDirectory();
      if (dir == null) {
        throw const FileSystemException('the Downloads folder is unknown');
      }
      final file = File('${dir.path}${Platform.pathSeparator}$name');
      await file.writeAsString(text, flush: true);
      _log.info('log file saved to the Downloads folder: $name');
      return file.path;
    } on Object catch (e) {
      _log.error('log file is not saved to the Downloads folder', e);
      throw PlatformCommandError('save_unavailable', '$e');
    }
  }

  @override
  Future<Map<String, String>> countryNames(
    List<String> codes,
    String lang,
  ) async {
    try {
      return await windowsCountryNames(codes, lang);
    } on IpcError catch (e) {
      _log.error('country names are not available: ${e.message}');
      throw PlatformCommandError(e.code, e.message);
    }
  }

  static Never _android(String what) => throw PlatformCommandError(
    WindowsCodes.notSupported,
    '$what is an android screen: not in the windows version',
  );

  @override
  Future<InstalledApps> installedApps() async => _android('installed apps');

  /// Значков приложений Android на Windows нет: экран показал бы общий.
  @override
  Future<Uint8List?> appIcon(String packageName, int sizePx) async => null;

  @override
  Future<BatteryStatus> batteryStatus() async => _android('battery status');

  @override
  Future<void> requestIgnoreBatteryOptimizations() async =>
      _android('battery optimization');

  @override
  Future<String> openBatterySettings() async => _android('battery settings');

  @override
  Future<void> openVpnSettings() async => _android('vpn settings');

  @override
  Future<PrivateDnsStatus> privateDns() async => _android('private dns');

  @override
  Future<LanProbe> lanProbe(List<int> ports, int timeoutMs) async =>
      _android('lan probe');
}
