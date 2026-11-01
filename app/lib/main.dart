import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tayra_api/tayra_api.dart';

import 'src/account/account_controller.dart';
import 'src/account/api_route.dart';
import 'src/account/bootstrap.dart';
import 'src/account/device_store.dart';
import 'src/app.dart';
import 'src/config.dart';
import 'src/diag/jank_watch.dart';
import 'src/diag/main_thread_stalls.dart';
import 'src/licenses.dart';
import 'src/log.dart';
import 'src/platform/direct_http.dart';
import 'src/platform/platform.dart';
import 'src/platform/windows/pipe_vpn_bridge.dart';
import 'src/platform/windows/windows_platform.dart';
import 'src/reports/block_report_queue.dart';
import 'src/session_store.dart';
import 'src/settings/local_settings.dart';
import 'src/settings/prefs_backend.dart';
import 'src/update/update_config.dart';
import 'src/update/update_controller.dart';
import 'src/update/update_platform.dart';
import 'src/version.dart';
import 'src/vpn/vpn_controller.dart';

Future<void> main() async {
  final log = AppLog();
  WidgetsFlutterBinding.ensureInitialized();
  // Ни одна ошибка не теряется (правила проекта): ошибки кадра и необработанные асинхронные — в журнал с местом.
  FlutterError.onError = (details) {
    log.error('flutter error', details.exception, details.stack);
    FlutterError.presentError(details);
  };
  WidgetsBinding.instance.platformDispatcher.onError = (error, stack) {
    log.error('uncaught error', error, stack);
    return true;
  };
  // Лицензии Go-компонентов, Go и библиотек Android — для страницы «Лицензии» (тексты читаются, когда её открыли).
  registerComponentLicenses(log);

  final AppServices services;
  try {
    services = await _startServices(log);
  } catch (e, st) {
    // Неверные параметры сборки или недоступное хранилище: понятный экран вместо пустого окна.
    log.error('startup failed', e, st);
    runApp(_StartupError('$e'));
    return;
  }
  _watchStalls(services);
  runApp(TayraApp(services: services));
}

/// Зависания интерфейса — в журнал (docs/07, «Зависания интерфейса»): кадры, цикл событий Dart, главный поток Android;
/// последним событием — состояние и лента службы и обновление аккаунта (только названия).
void _watchStalls(AppServices s) {
  final jank = JankWatch(log: s.log, screens: s.screens)..start();
  if (Platform.isWindows) {
    // Слежение за главным потоком — мост Android (MainThreadWatch.kt); на Windows его нет (W3), кадры и цикл событий
    // Dart JankWatch видит и так.
    s.log.info(
      'main thread stall watch: android only, on windows frames and the dart event loop are watched',
    );
  } else {
    unawaited(AndroidMainThreadStalls(jank, s.log).start());
  }
  s.vpn.addListener(
    () => jank.noteEvent('vpn status ${s.vpn.value.state.name}'),
  );
  s.vpn.feed.addListener(() => jank.noteEvent('vpn feed'));
  s.account.addListener(() => jank.noteEvent('account update'));
}

Future<AppServices> _startServices(AppLog log) async {
  final config = AppConfig.fromEnvironment(log);
  final updateConfig = _updateConfig(log);
  final prefs = SharedPreferencesAsync();
  final settings = await LocalSettingsStore.open(
    PrefsSettingsBackend(prefs),
    localSettingSpecs,
    log,
  );
  // Срок хранения журнала интерфейса (`log_retention_days`): до этой строки действует только предел по числу записей.
  syncLogRetention(log, settings);
  final tokens = SecureTokenStore();
  String? token;
  try {
    token = await tokens.read();
  } catch (e) {
    // Ключ Keystore мог пропасть (сброс блокировки экрана, перенос): сессию не прочесть — вход заново, причина в журнале.
    log.error('session token is not readable; signing in again is required', e);
    await tokens.delete();
  }
  late final AppServices services;
  // Адреса API: зашитые в сборку и полученные из GET /v1/config; адреса подписок — только полученные (база ленты
  // устройства — в её config_url). Порядок и возврат на основной — EndpointPool (docs/07, «Резервные адреса»).
  void endpointLog(String m, {bool warn = false}) =>
      warn ? log.warn(m) : log.info(m);
  final apiEndpoints = EndpointPool(
    kind: EndpointKind.api,
    builtIn: config.apiUrls,
    primaryRetry: config.primaryRetry,
    store: PrefsEndpointStore(prefs, EndpointKind.api),
    log: endpointLog,
  );
  final subEndpoints = EndpointPool(
    kind: EndpointKind.sub,
    builtIn: const [],
    primaryRetry: config.primaryRetry,
    store: PrefsEndpointStore(prefs, EndpointKind.sub),
    log: endpointLog,
  );
  await apiEndpoints.load();
  await subEndpoints.load();
  final userAgent = TayraApi.userAgentFor(
    platform: _platformName,
    version: appVersionName,
    build: appVersionCode,
  );
  final bridge = _vpnBridge(log);
  final vpn = VpnController(bridge, log);
  // Запасной путь мимо VPN (docs/07, «API мимо VPN»): только пока VPN поднят и путь включён в сборке
  // (`TAYRA_API_DIRECT_FALLBACK`). Без VPN запросы и так идут напрямую.
  final direct = DirectRoute(
    client: DirectNetworkClient(timeout: config.requestTimeout, log: log),
    active: () => config.directFallback && vpnIsOn(vpn.value.state),
  );
  final api = TayraApi(
    endpoints: apiEndpoints,
    subEndpoints: subEndpoints,
    userAgent: userAgent,
    httpClient: http.Client(),
    timeout: config.requestTimeout,
    sessionToken: () => services.sessionToken,
    direct: direct,
  );
  final PlatformBridge platform = switch (bridge) {
    final PipeVpnBridge pipe => WindowsPlatform(log, pipe),
    _ => AndroidPlatform(log),
  };
  final update = UpdateNotice(log);
  api.onClientUpdate = update.report;
  final account = AccountController(
    api: api,
    log: log,
    devices: SecureDeviceStore(),
    feeds: vpn,
    platform: platform,
    wgKeys: vpn,
    fallbackCabinet: config.apiUrl,
    onSessionLost: () => services.sessionLost(),
    onDeviceReused: () => services.deviceReused(),
  );
  services = AppServices(
    log: log,
    config: config,
    settings: settings,
    tokens: tokens,
    api: api,
    vpn: vpn,
    platform: platform,
    account: account,
    update: update,
    // Свой клиент HTTP: загрузка APK не делит соединения с запросами API.
    updates: UpdateController(
      config: updateConfig,
      client: http.Client(),
      timeout: config.requestTimeout,
      userAgent: userAgent,
      store: PrefsUpdateStore(prefs, log.warn),
      platform: AndroidUpdatePlatform(log),
      settings: settings,
      log: log,
      installedBuild: appVersionCode,
      vpnOn: () => vpnIsOn(vpn.value.state),
      // Копия обновлений на панели (VPN-system docs/18): те же адреса, что у API, без влияния на их перебор.
      panelAddresses: apiEndpoints.ranked,
      direct: direct,
    ),
    reports: BlockReportQueue(PrefsQueueStore(prefs), log),
    route: ApiRoute(api: api, vpn: vpn, account: account, log: log),
    bootstrap: BootstrapKeys(SecureBootstrapKeyStore()),
    sessionToken: token,
  );
  await vpn.start();
  if (platform.features.serviceSettings) {
    // Настройки службы (`vpn_checks_while_asleep`, `log_retention_days`) — ей сейчас и при каждом изменении; подписка
    // живёт, пока живёт приложение.
    vpn.syncServiceSettings(settings);
    // Старая запись Keystore — в фоне: первый кадр её не ждёт (ошибки она пишет в журнал сама).
    unawaited(_dropLegacyFeedCache(log));
  } else {
    // Windows: локальные настройки службы — все про службу Android (сон, уведомление, постоянная VPN, включение
    // телефона); у службы Windows своих настроек пока нет (docs/08, «Интерфейс на Windows»). Ленты в хранилище
    // интерфейса Windows не было никогда — старую запись чистить незачем.
    log.info(
      'vpn service settings: android only, the windows service has none yet; nothing is sent',
    );
  }
  // Проверка обновлений — в фоне: запуск её не ждёт, отказ — код на экране и строка в журнале (VPN не затрагивается).
  unawaited(
    services.updates.start().catchError(
      (Object e, StackTrace st) => log.error('update: start failed', e, st),
    ),
  );
  await account.start();
  // GET /v1/config — в фоне (docs/07, «Зависания интерфейса»): при недоступной панели первый кадр ждал бы тайм-аут
  // каждого адреса API (по 20 с), и приложение стояло бы на заставке. До ответа экраны работают как без конфигурации
  // (кабинет — основной адрес API, вход через Telegram и Google — когда она придёт), это пишется в журнал.
  log.info(
    'client config is loaded in the background: the first screen does not wait for it',
  );
  unawaited(
    _loadConfig(account, update).catchError(
      (Object e, StackTrace st) =>
          log.error('client config: load failed', e, st),
    ),
  );
  return services;
}

/// Платформа в `User-Agent` (`TayraAndroid/…` или `TayraWindows/…`, панель различает их) и ключ минимальной сборки
/// в `GET /v1/config` (`min_client_versions.android` или `.windows`): сборка Windows не сравнивается с номером Android.
final _platformName = Platform.isWindows ? 'Windows' : 'Android';

/// Обновления по подписанному списку версий — APK Android (docs/07, «Обновления»). На Windows — подписанный updater и
/// свой список версий (W4): до него обновления выключены явно, строкой журнала, а не ключами сборки.
UpdateConfig _updateConfig(AppLog log) {
  if (Platform.isWindows) {
    log.warn(
      'update config: android apk updates are not for windows; windows updates come with the signed updater (W4)',
    );
    return UpdateConfig(keys: const [], mirror: null);
  }
  return UpdateConfig.fromEnvironment(log);
}

/// Мост к VPN-службе: на Windows — именованный канал службы TayraVpn (docs/08-windows-architecture.md), иначе —
/// Pigeon к службе Android. Выбор — в журнале.
VpnBridge _vpnBridge(AppLog log) {
  if (Platform.isWindows) {
    log.info('vpn bridge: windows service TayraVpn over a named pipe');
    return PipeVpnBridge.windows(
      log: log,
      build: '$appVersionName+$appVersionCode',
    );
  }
  return PigeonVpnBridge();
}

/// `GET /v1/config` и минимальная сборка из него — та же плашка, что у 426 и заголовка ленты.
Future<void> _loadConfig(AccountController account, UpdateNotice update) async {
  await account.loadConfig();
  final min = account.config?.minClientVersions[_platformName.toLowerCase()];
  if (min != null) {
    update.report(
      ClientUpdate(minBuild: min, source: ClientUpdateSource.config),
    );
  }
}

/// До 25.10.2026 ленту хранил интерфейс (`feed_cache` в Keystore); теперь её единственный писатель — служба :vpn
/// (docs/03-storage-and-secrets.md). Старая запись удаляется один раз со строкой в журнале; не удалилась — строка
/// `error`, запуск продолжается (запись больше никто не читает).
Future<void> _dropLegacyFeedCache(AppLog log) async {
  const storage = FlutterSecureStorage();
  try {
    if (await storage.containsKey(key: 'feed_cache')) {
      await storage.delete(key: 'feed_cache');
      log.info(
        'the feed cache of the interface is removed: the vpn service keeps the feed now',
      );
    }
  } on Object catch (e) {
    log.error('the old feed cache of the interface is not removed', e);
  }
}

class _StartupError extends StatelessWidget {
  const _StartupError(this.message);

  final String message;

  @override
  Widget build(BuildContext context) => MaterialApp(
    home: Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          // Текст на английском: локализация ещё не загружена. Код ошибки — в журнале (startup failed).
          child: Text('Tayra VPN could not start: $message'),
        ),
      ),
    ),
  );
}
