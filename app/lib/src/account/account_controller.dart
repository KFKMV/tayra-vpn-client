import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:tayra_api/tayra_api.dart';

import '../log.dart';
import '../platform/platform.dart';
import '../version.dart';
import '../vpn/vpn_controller.dart';
import 'device_store.dart';
import 'feed_choice.dart';
import 'protocols.dart';

/// Требование обновить приложение — для плашки (426, `Tayra-Client-Update`, `min_client_versions`). Сборка не ниже
/// минимальной — ничего; уже показанное не сбрасывается, пока не придёт большее требование.
class UpdateNotice extends ValueNotifier<ClientUpdate?> {
  UpdateNotice(this._log, {this.build = appVersionCode}) : super(null);

  final AppLog _log;

  /// Своя сборка (versionCode).
  final int build;

  void report(ClientUpdate u) {
    if (u.minBuild <= build) return;
    if (value != null &&
        value!.minBuild >= u.minBuild &&
        value!.downloadUrl != null) {
      return;
    }
    _log.warn(
      'client update required: build $build < ${u.minBuild} (${u.source.name})',
    );
    value = ClientUpdate(
      minBuild: u.minBuild,
      source: u.source,
      downloadUrl: u.downloadUrl ?? value?.downloadUrl,
    );
  }
}

/// Сессия кончилась на панели (401 `session_required`): вход заново.
class SessionLost implements Exception {
  @override
  String toString() => 'SessionLost';
}

/// Состояние аккаунта для экранов: конфигурация клиента, профиль, подписка, устройство этого телефона, лента.
/// Каждая ошибка возвращается вызывающему (экран показывает текст по коду) и пишется в журнал; `session_required`
/// ещё и закрывает сессию на устройстве ([onSessionLost]).
class AccountController extends ChangeNotifier {
  AccountController({
    required this.api,
    required this.log,
    required this.devices,
    required this.feeds,
    required this.platform,
    required this.wgKeys,
    required this.fallbackCabinet,
    required this.onSessionLost,
    required this.onDeviceReused,
  });

  final TayraApi api;
  final AppLog log;
  final DeviceStore devices;

  /// Лента — у службы :vpn (docs/03-storage-and-secrets.md, «Лента в службе»): ей — источник, от неё — лента для
  /// экранов. Хранит, получает по ETag и обновляет в фоне служба; интерфейс ленту не сохраняет.
  final FeedService feeds;
  final PlatformBridge platform;

  /// Открытый ключ WireGuard/AmneziaWG устройства — от службы :vpn (там же приватный).
  final WgKeySource wgKeys;

  /// Адрес кабинета, пока `GET /v1/config` не ответил или `cabinet_url` не задан: основной origin API сборки (первый
  /// из `TAYRA_API_URLS` или `TAYRA_API_URL`) — по умолчанию на панели `CABINET_URL` и есть origin API (VPN-system
  /// docs/18). Резервный адрес API кабинетом не становится: App Links и мост Telegram — только на основном хосте
  /// (docs/07, «Резервные адреса»). Переход — строкой в журнале.
  final Uri fallbackCabinet;
  final Future<void> Function() onSessionLost;

  /// Панель узнала этот телефон и продолжила на прежнем его устройстве (`reused: true` у `POST /v1/devices` или
  /// `install-mark`; VPN-system docs/04, «Тот же телефон — то же устройство»): интерфейс сообщает это пользователю.
  final void Function() onDeviceReused;

  ClientConfig? config;
  Me? me;
  SubscriptionView? subscription;
  AppDeviceRecord? device;

  /// Это устройство в `GET /v1/devices` (настройки, место выхода); null — ещё не загружено.
  Device? deviceInfo;
  DeviceIdentity? identity;

  /// Последняя лента native-v1 службы (для панели протоколов и сообщений ленты); в журнал не пишется.
  NativeConfig? feed;
  String? _feedEtag;

  /// Тело той же ленты: есть — у службы сохранена лента, по ней можно подключиться и без панели. В журнал не пишется.
  Uint8List? feedBody;

  /// Последняя лента пришла с резервного адреса подписок (пометка «Используется резервный адрес»).
  bool feedViaReserve = false;

  /// ETag ленты, по которой ключ WireGuard уже отправлялся: по одной ленте — одна попытка (без повторов по кругу).
  String? _wgKeySentFor;

  /// Устройство, у которого отметка установки уже сверена с панелью за этот запуск ([_ensureInstallMark]).
  int? _installMarkedFor;

  /// Места (`GET /v1/servers`), описание настроек устройств (`GET /v1/settings`) и названия стран — для экранов.
  Servers? servers;
  SettingSpecs? specs;
  final countryNames = <String, String>{};
  String? _countryLang;
  var _cabinetFallbackLogged = false;

  /// Адрес кабинета: `cabinet_url` из `GET /v1/config`, иначе [fallbackCabinet] (с записью в журнал один раз).
  Uri get cabinet {
    final c = config?.cabinetUrl;
    if (c != null) return c;
    if (!_cabinetFallbackLogged) {
      _cabinetFallbackLogged = true;
      log.warn(
        'cabinet_url is unknown (config ${config == null ? 'not loaded' : 'has none'}): using the API origin ${fallbackCabinet.origin}',
      );
    }
    return fallbackCabinet;
  }

  /// Подписка действует (платная или пробная).
  bool get active => subscription?.active ?? false;

  /// Платная подписка — можно выбирать место.
  bool get paid => subscription?.status == SubscriptionView.statusActive;

  bool get vpnBlocked =>
      (me?.vpnBlocked ?? false) || (subscription?.vpnBlocked ?? false);

  /// Ошибка API: `session_required` — сессия закрывается ([SessionLost]); остальное — как есть.
  Future<T> guard<T>(String what, Future<T> Function() f) async {
    try {
      return await f();
    } on ApiException catch (e) {
      log.warn(
        '$what failed: ${e.code}${e.status == null ? '' : ' (${e.status})'}',
      );
      if (e.code == ApiException.sessionRequired) {
        await onSessionLost();
        throw SessionLost();
      }
      rethrow;
    }
  }

  /// Запуск без сети: устройство из Keystore (испорчено — удаляется с записью в журнал), лента службы и источник ленты
  /// службе (адрес ленты устройства и сохранённые с прошлого запуска адреса подписок). `GET /v1/config` здесь не
  /// ждётся (docs/07, «Зависания интерфейса»): при недоступной панели запуск ждал бы тайм-аут каждого адреса API, и
  /// приложение стояло бы на заставке. Конфигурацию вызывающий загружает отдельно ([loadConfig]); новые адреса подписок
  /// из неё тоже уходят службе.
  Future<void> start() async {
    try {
      device = await devices.read();
    } on Object catch (e) {
      log.error(
        'app device record is not readable; the device is linked again',
        e,
      );
      await devices.delete();
      device = null;
    }
    final saved = device;
    if (saved != null && saved.configUrlFixed) {
      // Запись от прежней панели (format=sing-box после «Продолжить на нём»): адрес ленты исправлен и сохраняется.
      log.warn(
        'app device ${saved.id}: the saved feed address was not native-v1; '
        'it is replaced by format=native-v1 and saved',
      );
      await devices.write(saved);
    }
    feeds.feed.addListener(_onServiceFeedChanged);
    await _applyServiceFeed();
    if (device == null) {
      // Устройства нет (первый запуск, выход): у службы не должно остаться ленты прежнего устройства.
      if (feedBody != null) await _clearSource('no app device on this phone');
    } else {
      await _syncSource();
    }
  }

  /// Поколение ленты: растёт с каждой новой лентой службы и при сбросе ленты ([clear], удалённое устройство). Разбор в
  /// изоляте, закончившийся после новой ленты, отбрасывается — старая лента не перекрывает новую.
  var _feedGen = 0;

  /// Лента, которая сейчас разбирается в отдельном изоляте, и итог этого разбора: та же лента ещё раз (служба сообщает
  /// её и в ответе на запрос, и подписчикам) ждёт того же разбора, а не запускает второй.
  ({Uint8List body, String? etag, Future<void> done})? _parsing;

  /// Разбор ленты, который ещё идёт в отдельном изоляте; нет такого — завершённый Future. Для тестов.
  @visibleForTesting
  Future<void> get feedParsed => _parsing?.done ?? Future.value();

  void _onServiceFeedChanged() => unawaited(_applyServiceFeed());

  /// Лента от службы → экраны. Не разбирается (служба сохранила ленту, которую эта версия интерфейса не читает) —
  /// строка в журнале, ленты на экранах нет (подключиться служба может и так).
  ///
  /// Маленькая лента разбирается сразу, до возврата из функции; большая (от [feedIsolateMinBytes]) — в отдельном
  /// изоляте, чтобы не задерживать кадры (tayra_api, feed_parse.dart): до конца разбора экраны показывают прежнюю.
  /// Вызывающий, которому нужна новая лента ([ensureWgKey], «Подключить»), ждёт возвращённый Future.
  Future<void> _applyServiceFeed() {
    final st = feeds.feed.value;
    final body = st.body;
    final update = st.clientUpdate;
    if (update != null) {
      api.onClientUpdate?.call(
        ClientUpdate(minBuild: update, source: ClientUpdateSource.feedHeader),
      );
    }
    // Экраны перестраиваются, только если что-то изменилось: служба сообщает ленту и при каждом ответе 304.
    final changed = feedViaReserve != st.viaReserve;
    feedViaReserve = st.viaReserve;
    if (body == null) {
      final had = feedBody != null;
      _feedGen++;
      feed = null;
      feedBody = null;
      _feedEtag = null;
      if (changed || had) notifyListeners();
      return Future.value();
    }
    if (st.etag == _feedEtag && listEquals(body, feedBody)) {
      if (changed) notifyListeners();
      return Future.value();
    }
    final p = _parsing;
    if (p != null && p.etag == st.etag && listEquals(p.body, body)) {
      if (changed) notifyListeners();
      return p.done;
    }
    final gen = ++_feedGen;
    if (!feedParsedInIsolate(body.length)) {
      try {
        _adoptFeed(st, body, parseNativeFeedHere(body));
      } on Object catch (e) {
        _rejectFeed(e);
      }
      notifyListeners();
      return Future.value();
    }
    if (changed) notifyListeners();
    final done = _parseInIsolate(gen, st, body);
    _parsing = (body: body, etag: st.etag, done: done);
    return done;
  }

  Future<void> _parseInIsolate(int gen, FeedState st, Uint8List body) async {
    try {
      final parsed = await parseNativeFeedInIsolate(body);
      if (gen != _feedGen) {
        log.info(
          'native-v1 feed (${body.length} bytes) is dropped after parsing: a newer feed came meanwhile',
        );
        return;
      }
      _adoptFeed(st, body, parsed);
    } on Object catch (e) {
      if (gen != _feedGen) {
        log.info(
          'native-v1 feed (${body.length} bytes) is not readable, but a newer feed came meanwhile: $e',
        );
        return;
      }
      _rejectFeed(e);
    } finally {
      if (identical(_parsing?.body, body)) _parsing = null;
    }
    notifyListeners();
  }

  void _adoptFeed(FeedState st, Uint8List body, ParsedFeed parsed) {
    feed = parsed.config;
    feedBody = body;
    _feedEtag = st.etag;
    log.info(
      'native-v1 feed from the vpn service: ${feed!.nodes.length} nodes, active ${feed!.active}, '
      'protocol ${feed!.choice.protocol}${st.fromCache ? ' (saved)' : ''}; ${body.length} bytes parsed in '
      '${parsed.elapsed.inMilliseconds} ms ${parsed.offMain ? 'off the ui isolate' : 'on the ui isolate'}',
    );
  }

  void _rejectFeed(Object e) {
    log.error('native-v1 feed from the vpn service is not readable', e);
    feed = null;
    feedBody = null;
    _feedEtag = null;
  }

  /// Источник ленты службе. Служба недоступна — строка в журнале: лента тогда только та, что служба уже сохранила.
  Future<void> _syncSource() async {
    final d = device;
    if (d == null) return;
    try {
      await feeds.setFeedSource(
        FeedSource(
          configUrl: d.configUrl.toString(),
          deviceId: d.id,
          subEndpoints: [
            for (final u in api.subEndpoints?.received ?? const <Uri>[])
              u.toString(),
          ],
          userAgent: api.userAgent,
          timeoutSeconds: api.timeout.inSeconds,
          primaryRetryMinutes: api.endpoints.primaryRetry.inMinutes,
        ),
      );
    } on VpnCommandError catch (e) {
      log.error('feed source is not passed to the vpn service: ${e.code}');
    }
  }

  Future<void> _clearSource(String why) async {
    log.info('feed source is removed from the vpn service: $why');
    try {
      await feeds.clearFeedSource();
    } on VpnCommandError catch (e) {
      log.error('feed source is not removed from the vpn service: ${e.code}');
    }
  }

  /// Идущая загрузка конфигурации: второй вызов (экран входа при запуске) ждёт её, а не шлёт второй запрос.
  Future<void>? _configLoad;

  /// `GET /v1/config`. Не ответил — экраны работают без него (вход по почте, кабинет — [fallbackCabinet]).
  Future<void> loadConfig() =>
      _configLoad ??= _loadConfig().whenComplete(() => _configLoad = null);

  Future<void> _loadConfig() async {
    try {
      config = await api.config();
      if (config!.google == null) {
        // Панель старше 28.10.2026: в GET /v1/config нет sign_in.google — кнопки входа через Google нет.
        log.info(
          'the panel has no sign_in.google: Google sign-in is not offered',
        );
      }
      // Резервные адреса: хранятся и пробуются при следующих запросах — так новые домены доходят до приложения, даже
      // когда старые заблокированы (ответ мог прийти и через туннель VPN).
      api.endpoints.setReceived(config!.apiEndpoints);
      final subsBefore = api.subEndpoints?.received;
      api.subEndpoints?.setReceived(config!.subEndpoints);
      // Новые адреса подписок — и службе: ленту получает она.
      if (subsBefore != null &&
          !listEquals(subsBefore, api.subEndpoints?.received)) {
        await _syncSource();
      }
      final platformName = platform.features.name;
      final min = config!.minClientVersions[platformName];
      log.info(
        'client config: telegram sign-in ${config!.telegram.available ? 'on' : 'off (${config!.telegram.reason})'}, '
        'min $platformName build ${min ?? 'none'}, support ${config!.supportContact == null ? 'not set' : 'set'}, '
        'api addresses ${config!.apiEndpoints.length}, subscription addresses ${config!.subEndpoints.length}',
      );
      notifyListeners();
    } on ApiException catch (e) {
      log.warn('client config is not loaded: ${e.code}');
    }
  }

  /// Идентификатор и модель устройства (один раз за запуск). Отказ платформы — null с записью в журнале.
  Future<DeviceIdentity?> ensureIdentity() async {
    if (identity != null) return identity;
    try {
      identity = await platform.identity();
    } on PlatformCommandError catch (e) {
      log.error('device identity unavailable: ${e.code}');
    }
    return identity;
  }

  /// Профиль, отметка установки этого устройства, подписка и это устройство. Отметка — до подписки: если панель
  /// продолжила на прежнем устройстве телефона, число устройств в подписке уже новое.
  Future<void> refresh() async {
    final id = await ensureIdentity();
    me = await guard('GET /v1/me', api.me);
    await _ensureInstallMark(id);
    subscription = await guard(
      'GET /v1/subscription',
      () => api.subscription(deviceId: id?.deviceId),
    );
    if (device != null) await refreshDevice();
    await _renameBotDevice(id);
    notifyListeners();
  }

  /// Устройство из упаковки входа через бота названо ботом (`AppBootstrapDeviceName` панели — «Android»: модели
  /// компьютера бот не знает). На Windows ([PlatformFeatures.botDeviceModelName]) при первом обновлении с панелью оно
  /// получает имя модели, как при обычном входе (`device.id` службы, имя по умолчанию «Производитель Модель»).
  /// Пользователь уже переименовал его (имя на панели не то, что прислал бот) — имя остаётся. Отказ — строка журнала и
  /// повтор при следующем обновлении; идентификатора нет — тоже повтор.
  Future<void> _renameBotDevice(DeviceIdentity? id) async {
    final d = device;
    if (d == null || !d.modelNamePending) return;
    final onPanel = deviceInfo;
    if (onPanel == null) return;
    if (onPanel.name != d.name) {
      log.info(
        'app device ${d.id} from the bot sign-in package was renamed by the user: the name is kept',
      );
      await _saveRecord(d.renamed(onPanel.name));
      return;
    }
    if (id == null) {
      log.warn(
        'app device ${d.id} from the bot sign-in package keeps the name from the bot: no model of this computer yet '
        '(retried at the next refresh)',
      );
      return;
    }
    try {
      await guard(
        'PATCH /v1/devices/${d.id}',
        () => api.renameDevice(d.id, id.model),
      );
    } on ApiException catch (e) {
      log.warn(
        'app device ${d.id} from the bot sign-in package is not renamed to the model (${e.code}): retried at the next '
        'refresh',
      );
      return;
    }
    deviceInfo = onPanel.copyWith(name: id.model);
    await _saveRecord(d.renamed(id.model));
    log.info(
      'app device ${d.id} from the bot sign-in package renamed to the model of this ${platform.features.name} device '
      '(the bot does not know it)',
    );
  }

  /// Запись устройства в хранилище; не сохранилась — строка журнала (на панели всё уже сделано; при следующем запуске
  /// замена имени повторится и увидит, что имя уже другое).
  Future<void> _saveRecord(AppDeviceRecord r) async {
    try {
      await devices.write(r);
      device = r;
    } on Object catch (e) {
      log.warn('the device record is not saved in the secure storage: $e');
    }
  }

  /// Это устройство в списке устройств. Его там нет (удалено в кабинете) — запись удаляется, привязка заново.
  Future<void> refreshDevice() async {
    final d = device;
    if (d == null) return;
    final list = await guard('GET /v1/devices', api.devices);
    final found = list.devices.where((x) => x.id == d.id).firstOrNull;
    if (found == null) {
      log.warn('app device ${d.id} is no longer on the panel: linking again');
      await devices.delete();
      await _clearSource('the device is removed on the panel');
      device = null;
      deviceInfo = null;
      _feedGen++;
      feed = null;
      feedBody = null;
    } else {
      deviceInfo = found;
    }
    notifyListeners();
  }

  /// Устройство `app` этого телефона с именем [name] (по умолчанию — модель телефона). С идентификатором устройства
  /// (`Tayra-Device-Id`) панель возвращает прежнее устройство этого телефона, если оно есть (`reused`: место в лимите
  /// не тратится, имя прежнее). Идентификатора нет (отказ платформы, строка в журнале у [ensureIdentity]) — как раньше,
  /// новое устройство; это видно в журнале.
  Future<void> addDevice(String name) async {
    final id = await ensureIdentity();
    if (id == null) {
      log.warn(
        'app device is added without the device identifier: the panel cannot find an earlier device of this phone',
      );
    }
    final added = await guard(
      'POST /v1/devices',
      () => api.addAppDevice(name, deviceId: id?.deviceId),
    );
    await _keep(
      AppDeviceRecord(
        id: added.deviceId,
        name: added.name,
        configUrl: added.configUrl,
      ),
      added.device,
    );
    if (id != null) _installMarkedFor = added.deviceId;
    switch (added.reused) {
      case true:
        log.info(
          'app device ${added.deviceId} reused: the panel knows this phone (install mark), new token and keys, '
          'no new place in the device limit',
        );
        onDeviceReused();
      case false:
        log.info('app device ${added.deviceId} added');
      case null:
        log.warn(
          'app device ${added.deviceId} added; the panel did not say whether it reused a device of this phone (older panel)',
        );
    }
  }

  /// Отметка установки этого устройства на панели (`POST /v1/devices/{id}/install-mark`; VPN-system docs/04): после
  /// входа через бота устройство упаковки уступает место прежнему устройству этого телефона — приложение переходит на
  /// него (новый токен и ключи, ленту служба перечитывает) и сообщает об этом; устройство без отметки её получает. Раз
  /// за запуск на устройство после ответа панели; отказ — строка в журнале и повтор при следующем обновлении (вход уже
  /// состоялся, ошибка пользователю не мешает). Дубликаты панель не сливает — это видно в журнале.
  Future<void> _ensureInstallMark(DeviceIdentity? id) async {
    final d = device;
    if (d == null || _installMarkedFor == d.id) return;
    if (id == null) {
      _installMarkedFor = d.id;
      log.warn(
        'install mark of app device ${d.id} is not sent: no device identifier',
      );
      return;
    }
    final InstallMark m;
    try {
      m = await guard(
        'POST /v1/devices/${d.id}/install-mark',
        () => api.markInstall(d.id, deviceId: id.deviceId),
      );
    } on ApiException catch (e) {
      log.warn(
        'install mark of app device ${d.id} is not sent (${e.code}): retried at the next refresh',
      );
      return;
    }
    _installMarkedFor = m.deviceId;
    switch (m.result) {
      case InstallMark.reusedResult:
        final info = m.device!;
        await _keep(
          AppDeviceRecord(
            id: m.deviceId,
            name: info.name,
            configUrl: m.configUrl!,
          ),
          info,
        );
        log.info(
          'app device ${m.replacedDeviceId} gave way to the earlier device ${m.deviceId} of this phone (install mark): '
          'new token and keys, no new place in the device limit',
        );
        onDeviceReused();
      case InstallMark.duplicateResult:
        log.info(
          'install mark of app device ${d.id}: another device of the account belongs to this phone; '
          'duplicates are not merged, the user removes the extra one',
        );
      case InstallMark.otherInstallResult:
        log.warn(
          'install mark of app device ${d.id}: the panel keeps the mark of another install',
        );
      case InstallMark.markedResult || InstallMark.unchangedResult:
        log.info('install mark of app device ${d.id}: ${m.result}');
      default:
        log.warn(
          'install mark of app device ${d.id}: unknown result "${m.result}"',
        );
    }
  }

  /// `DELETE /v1/devices/{id}` — удалить другое устройство аккаунта (экран «Устройства»): место в лимите
  /// освобождается. Это устройство здесь не удаляется (его вход — «Выйти»): попытка — ошибка вызывающего.
  Future<void> removeDevice(Device d) async {
    if (d.id == device?.id) {
      throw StateError('the device of this phone is not removed from the list');
    }
    await guard('DELETE /v1/devices/${d.id}', () => api.revokeDevice(d.id));
    log.info('device ${d.id} (${d.type}) removed from the account');
  }

  /// `PATCH /v1/devices/{id}` — новое имя устройства [d] (без пробелов по краям; правила имени проверяет панель,
  /// `device_name_invalid`). Имя в журнал не пишется — только номер и тип. Устройство этого телефона — ещё и новое имя
  /// в [deviceInfo] и в записи Keystore; запись не сохранилась — строка в журнале (имя записи нигде не показывается,
  /// при следующей привязке оно снова придёт с панели), на панели имя уже новое.
  Future<void> renameDevice(Device d, String name) async {
    await guard(
      'PATCH /v1/devices/${d.id}',
      () => api.renameDevice(d.id, name),
    );
    log.info('device ${d.id} (${d.type}) renamed');
    final mine = device;
    if (mine == null || mine.id != d.id) return;
    deviceInfo = deviceInfo?.copyWith(name: name);
    final record = AppDeviceRecord(
      id: mine.id,
      name: name,
      configUrl: mine.configUrl,
      wgPublicKey: mine.wgPublicKey,
      wgProtocol: mine.wgProtocol,
    );
    try {
      await devices.write(record);
      device = record;
    } on Object catch (e) {
      log.warn('the new name of this device is not saved in the keystore: $e');
    }
    notifyListeners();
  }

  /// «Это устройство уже есть: продолжить на нём» — новый токен устройства [existing] (место в лимите не тратится).
  /// Ключи тоже новые: прежняя установка на этом месте перестаёт подключаться (так и сказано в подтверждении).
  Future<void> reuseDevice(Device existing) async {
    final r = await guard(
      'POST /v1/devices/${existing.id}/app-token',
      () => api.rotateAppToken(existing.id, rotateKeys: true),
    );
    await _keep(
      AppDeviceRecord(
        id: r.deviceId,
        name: existing.name,
        configUrl: r.configUrl,
      ),
      existing,
    );
    log.info(
      'app device ${r.deviceId} reused: new token, keys rotated ${r.keysRotated}',
    );
  }

  Future<void> _keep(AppDeviceRecord record, Device info) async {
    if (record.configUrlFixed) {
      log.warn(
        'app device ${record.id}: the panel sent a feed address without format=native-v1; '
        'it is replaced by format=native-v1 (the panel is older than 30.10.2026)',
      );
    }
    await devices.write(record);
    device = record;
    deviceInfo = info;
    _wgKeySentFor = null;
    // Новый адрес ленты (новое устройство или новый токен): служба сохраняет его и перечитывает ленту; ленты другого
    // устройства она удаляет сама.
    await _syncSource();
    notifyListeners();
  }

  /// Вход через бота без доступа к панели (bootstrap.dart): устройство и лента из упаковки — как будто
  /// `POST /v1/devices` и первая лента пришли от панели. Адреса API и подписок из упаковки сохраняются, как из
  /// `GET /v1/config` (новые резервные домены доходят до приложения и так). Ленту служба проверяет и сохраняет как свою
  /// ([FeedService.handFeed], без ETag: следующий запрос по `config_url` получит полную ленту). Отказ службы —
  /// [VpnCommandError] вызывающему (вход не состоялся, ключ ожидающего входа остаётся).
  ///
  /// Windows ([PlatformFeatures.feedHandover] нет): служба ленту от интерфейса не принимает — только стартовую ленту с
  /// подписью панели ([feedSignature], `feed.start`), которую проверяет ключом своей сборки сама (решение 01.11.2026,
  /// docs/08, «Вход на Windows»). Отказ подписи или срока — [VpnCommandError] (вход не состоялся, как на Android). Подписи
  /// нет (панель без `APP_BOOTSTRAP_FEED_KEY`) или в сборке службы нет ключа (`start_feed_off`) — запасной путь со строкой
  /// журнала: вход без стартовой ленты, служба запросит ленту по адресу устройства сама; при недоступной панели
  /// «Подключить» кончится `feed_missing`.
  Future<void> adoptBootstrap({
    required AppDeviceRecord record,
    required Uint8List feedBody,
    required List<Uri> apiEndpoints,
    required List<Uri> subEndpoints,
    String? feedSignature,
    DateTime? expiresAt,
  }) async {
    api.endpoints.setReceived(apiEndpoints);
    api.subEndpoints?.setReceived(subEndpoints);
    // Windows: имя от бота («Android») сменится на модель компьютера при первом обновлении с панелью (_renameBotDevice).
    if (platform.features.botDeviceModelName) {
      record = record.withModelNamePending();
    }
    await devices.write(record);
    device = record;
    deviceInfo = null;
    _wgKeySentFor = null;
    // Отметка установки — первым обновлением с панелью (refresh): до неё панель могла быть недоступна, ради этого
    // упаковка и есть.
    _installMarkedFor = null;
    await _syncSource();
    if (!platform.features.feedHandover) {
      await _handSignedStartFeed(record, feedBody, feedSignature, expiresAt);
      notifyListeners();
      return;
    }
    final st = await feeds.handFeed(feedBody, null);
    await _applyServiceFeed();
    final code = st.errorCode;
    if (code != null || feedBody.isEmpty) {
      throw VpnCommandError(
        code ?? 'feed_missing',
        'the vpn service did not take the start feed',
      );
    }
    log.info(
      'app device ${record.id} adopted from the bot sign-in package: start feed handed to the vpn service, '
      'api addresses ${apiEndpoints.length}, subscription addresses ${subEndpoints.length}',
    );
    notifyListeners();
  }

  /// Стартовая лента службе, которая принимает только подписанную панелью (Windows, `feed.start`).
  Future<void> _handSignedStartFeed(
    AppDeviceRecord record,
    Uint8List feedBody,
    String? signature,
    DateTime? expiresAt,
  ) async {
    final what = 'app device ${record.id} adopted from the bot sign-in package';
    if (signature == null || expiresAt == null) {
      log.warn(
        '$what: the panel did not sign the start feed (APP_BOOTSTRAP_FEED_KEY is not set on the panel): it is not '
        'handed to the ${platform.features.name} vpn service, the service fetches the feed by the device address itself',
      );
      return;
    }
    try {
      final st = await feeds.handStartFeed(
        feedBody,
        expires: expiresAt.toUtc().millisecondsSinceEpoch ~/ 1000,
        signature: signature,
      );
      await _applyServiceFeed();
      log.info(
        '$what: the start feed signed by the panel is taken by the vpn service '
        '(${st.body?.length ?? 0} bytes)',
      );
    } on VpnCommandError catch (e) {
      if (e.code != 'start_feed_off') rethrow;
      log.warn(
        '$what: this build of the vpn service has no panel key for the start feed (start_feed_off): the service '
        'fetches the feed by the device address itself',
      );
    }
  }

  /// Устройства `app` аккаунта — для «Это устройство уже есть».
  Future<List<Device>> appDevices() async {
    final list = await guard('GET /v1/devices', api.devices);
    return [
      for (final d in list.devices)
        if (d.type == Device.typeApp) d,
    ];
  }

  /// Пробный период с идентификатором устройства. Без идентификатора — отказ `device_id_unavailable`: один пробный
  /// период на устройство нельзя обойти отсутствием поля.
  Future<void> startTrial({required String lang}) async {
    final id = await ensureIdentity();
    if (id == null) {
      throw ApiException(
        code: 'device_id_unavailable',
        message: 'the device identifier is not available',
      );
    }
    final t = await guard(
      'POST /v1/trial',
      () => api.startTrial(deviceId: id.deviceId, lang: lang),
    );
    log.info('trial started until ${t.expiresAt.toUtc().toIso8601String()}');
    subscription = await guard(
      'GET /v1/subscription',
      () => api.subscription(deviceId: id.deviceId),
    );
    notifyListeners();
  }

  /// Лента этого устройства — запросом службы по ETag. Отказ запроса — [ApiException] с кодом (служба недоступна —
  /// `vpn_service_unavailable`); прежняя лента остаётся. Новая лента ждёт ключа WireGuard/AmneziaWG — он
  /// отправляется ([ensureWgKey]), и лента читается ещё раз.
  Future<void> refreshFeed() async {
    await _fetchFeed();
    if (await ensureWgKey()) await _fetchFeed();
  }

  Future<void> _fetchFeed() async {
    if (device == null) return;
    final FeedState st;
    try {
      st = await feeds.refreshFeed();
    } on VpnCommandError catch (e) {
      throw ApiException(code: e.code, message: e.message);
    }
    await _applyServiceFeed();
    final code = st.errorCode;
    if (code != null) {
      throw ApiException(
        code: code,
        message: 'the vpn service did not refresh the feed: $code',
      );
    }
  }

  /// Запасной путь «Подключить» (правила проекта, «Никаких скрытых подстановок»; docs/07, «Лента в службе»): служба
  /// ленту не получила ([why] — код её отказа), сохранённой у неё нет. Интерфейс берёт ленту своим клиентом API (тот же
  /// перебор адресов подписок, сеть процесса интерфейса) и передаёт службе, которая проверяет и сохраняет её как свою.
  /// Каждый шаг — строка в журнале. true — у службы теперь есть лента (вызывающий подключается — один раз).
  Future<bool> handFeedToService(String why) async {
    final d = device;
    if (d == null) return false;
    if (!platform.features.feedHandover) {
      // Служба Windows ленту от интерфейса не принимает (docs/08, «Канал»): запасного пути нет, отказ — с кодом службы.
      log.warn(
        'the vpn service has no feed ($why): the ${platform.features.name} service takes no feed from the interface',
      );
      return false;
    }
    log.warn(
      'the vpn service has no feed ($why): the interface fetches it with its own API client and hands it over',
    );
    final FeedResult r;
    try {
      r = await guard(
        'GET native-v1 feed (interface)',
        () => api.fetchFeed(d.configUrl),
      );
    } on ApiException catch (e) {
      log.warn('the interface did not get the feed either: ${e.code}');
      return false;
    }
    if (r is! FeedUpdated) {
      // Запрос без If-None-Match: 304 здесь быть не должно — это ответ не по правилам, ленты нет.
      log.warn(
        'the panel answered 304 to a feed request without ETag: nothing to hand over',
      );
      return false;
    }
    final FeedState st;
    try {
      st = await feeds.handFeed(r.body, r.etag);
    } on VpnCommandError catch (e) {
      log.error('the feed is not handed over to the vpn service: ${e.code}');
      return false;
    }
    await _applyServiceFeed();
    final code = st.errorCode;
    if (code != null || feedBody == null) {
      log.warn(
        'the vpn service did not take the handed feed: ${code ?? 'no feed'}',
      );
      return false;
    }
    log.info('feed handed over to the vpn service: connecting once with it');
    return true;
  }

  /// Ключ WireGuard/AmneziaWG этого устройства, если лента его ждёт ([wgProtocolFor]): открытый ключ — от службы
  /// :vpn (устройству, которому ключ ещё не отправлялся, — новая пара), затем `PUT /v1/devices/{id}/wg-key`. Ключ
  /// уже у другого устройства (`409 wg_key_in_use`) — новая пара и ещё одна попытка. true — ключ принят (ленту нужно
  /// перечитать). Отказ службы или панели — строка в журнале с кодом и false: остальные входы работают, а входы
  /// WireGuard/AmneziaWG при подключении показывают свой код (`wg_private_key_missing`).
  Future<bool> ensureWgKey() async {
    final d = device;
    final f = feed;
    if (d == null || f == null) return false;
    final proto = wgProtocolFor(f, protocol: protocol);
    if (proto == null) return false;
    final mark = _feedEtag ?? '';
    if (_wgKeySentFor == mark) {
      log.warn(
        'feed still waits for the wireguard key after it was sent: not sending again for this feed',
      );
      return false;
    }
    _wgKeySentFor = mark;
    try {
      var rotate = d.wgPublicKey == null;
      for (var attempt = 1; ; attempt++) {
        final key = await wgKeys.wgPublicKey(rotate: rotate);
        try {
          final r = await guard(
            'PUT /v1/devices/${d.id}/wg-key',
            () => api.setAppWgKey(d.id, publicKey: key, wgProtocol: proto),
          );
          final record = d.withWgKey(key, proto);
          await devices.write(record);
          device = record;
          log.info(
            'wireguard key accepted: protocol $proto, ${rotate ? 'new pair' : 'same pair'}'
            '${r.gatewayChanged ? ', entry changed' : ''}',
          );
          return true;
        } on ApiException catch (e) {
          if (e.code != 'wg_key_in_use' || attempt > 1) rethrow;
          log.warn('wireguard key is in use by another device: new pair');
          rotate = true;
        }
      }
    } on VpnCommandError catch (e) {
      log.error(
        'wireguard key is not available from the vpn service: ${e.code}',
      );
    } on ApiException catch (e) {
      log.warn('wireguard key is not sent: ${e.code}');
    }
    return false;
  }

  /// Изменение настроек устройства на панели; ответ обновляет [deviceInfo].
  Future<DeviceSettingsChange> updateSettings(
    Map<String, Object?> values,
  ) async {
    final d = device;
    if (d == null) throw StateError('no app device');
    final ch = await guard(
      'PATCH /v1/devices/${d.id}/settings',
      () => api.updateDeviceSettings(d.id, values),
    );
    log.info(
      'device settings changed: ${values.keys.join(', ')}'
      '${ch.switchedOff.isEmpty ? '' : ' (switched off: ${ch.switchedOff.join(', ')})'}'
      '${ch.removed.isEmpty ? '' : ' (removed from: ${ch.removed.keys.join(', ')})'}',
    );
    deviceInfo = deviceInfo?.copyWith(settings: ch.settings);
    notifyListeners();
    return ch;
  }

  /// `GET /v1/servers` и названия его стран (и стран нод ленты) на языке [lang].
  Future<void> loadServers({required String lang}) async {
    servers = await guard('GET /v1/servers', api.servers);
    log.info(
      'servers: ${servers!.countries.length} countries, order ${servers!.placeOrder}'
      '${servers!.placeOrderHeader == null ? '' : ' (${servers!.placeOrderHeader})'}, choose ${servers!.canChooseServer}',
    );
    await _loadCountryNames(lang);
    notifyListeners();
  }

  Future<void> _loadCountryNames(String lang) async {
    final codes =
        <String>{
              for (final c in servers?.countries ?? const <ServerCountry>[])
                c.country,
              ?deviceInfo?.exit?.country,
              // Страны нод ленты — для строки места текущего входа на главном экране (connectedPlace).
              for (final n in feed?.nodes ?? const <NativeNode>[])
                if (n.country.isNotEmpty) n.country,
            }
            .where((c) => _countryLang != lang || !countryNames.containsKey(c))
            .toList();
    if (codes.isEmpty) return;
    if (_countryLang != lang) countryNames.clear();
    _countryLang = lang;
    try {
      countryNames.addAll(await platform.countryNames(codes, lang));
    } on PlatformCommandError catch (e) {
      log.warn('country names unavailable (${e.code}): codes are shown');
      return;
    }
    final missing = codes.where((c) => !countryNames.containsKey(c));
    if (missing.isNotEmpty) {
      log.warn(
        'no country name for ${missing.join(', ')} in $lang: the code is shown',
      );
    }
  }

  /// `GET /v1/settings?lang=` (описания и названия вариантов на языке интерфейса).
  Future<SettingSpecs> loadSpecs({required String lang}) async {
    final cached = specs;
    if (cached != null && cached.lang == lang) return cached;
    specs = await guard('GET /v1/settings', () => api.settingSpecs(lang: lang));
    notifyListeners();
    return specs!;
  }

  /// Название настройки устройства по ключу на языке `GET /v1/settings` — для текстов ошибок настроек (errorText,
  /// `settingTitle`); описание не загружено или такой настройки нет — null, и текст показывает ключ.
  String? settingTitle(String key) =>
      specs?.settings.where((x) => x.key == key).firstOrNull?.title;

  /// Название страны на языке интерфейса; нет названия — код (это пишется в журнал при загрузке).
  String countryName(String code) => countryNames[code] ?? code;

  /// Название места: город на языке [lang] (`city_local`, иначе по-английски) или страна.
  String placeName(String country, String? city, String lang) {
    if (city == null || city.isEmpty) return countryName(country);
    for (final c in servers?.countries ?? const <ServerCountry>[]) {
      if (c.country != country) continue;
      for (final t in c.cities) {
        if (t.city == city) return t.cityFor(lang);
      }
    }
    final exit = deviceInfo?.exit;
    if (exit != null && exit.country == country && exit.city == city) {
      return exit.cityFor(lang) ?? city;
    }
    return city;
  }

  /// Выбранный протокол (настройка устройства `protocol`); нет устройства или настройки — «Авто».
  String get protocol {
    final v = deviceInfo?.settings['protocol'] ?? feed?.choice.protocol;
    return v is String ? v : protocolAuto;
  }

  /// Название варианта протокола на языке ответа `GET /v1/settings`; описание ещё не загружено — значение как есть.
  String protocolTitle(String value) {
    for (final sp in specs?.settings ?? const <SettingSpec>[]) {
      if (sp.key == 'protocol') return sp.valueTitle(value);
    }
    return value;
  }

  /// Смена места выхода (`POST /v1/devices/exit`, только платной подписке); [country] null — «Авто». Выбранного
  /// протокола в новом месте нет — протокол становится «Авто» (VPN-system docs/19), ответ — прежний протокол, иначе null.
  Future<String?> changePlace({String? country, String? city}) async {
    final d = device;
    if (d == null) throw StateError('no app device');
    await guard(
      'POST /v1/devices/exit',
      () => api.changeExit([d.id], country: country, city: city),
    );
    log.info(
      'exit place changed: ${country == null ? 'auto' : '$country${city == null ? '' : '/$city'}'}',
    );
    await refreshDevice();
    final p = protocol;
    final srv = servers;
    if (p == protocolAuto || srv == null) return null;
    final profiles = serverProfiles(srv, country: country, city: city);
    if (profiles.any((x) => profileMatches(p, x))) return null;
    log.info('protocol $p is not in the new place: switching to auto');
    await updateSettings({'protocol': protocolAuto});
    return p;
  }

  /// Выход: запись устройства удаляется (у другого аккаунта на этом телефоне — своё устройство).
  Future<void> clear() async {
    await devices.delete();
    await _clearSource('signed out');
    device = null;
    deviceInfo = null;
    _feedGen++;
    feed = null;
    feedBody = null;
    _feedEtag = null;
    _wgKeySentFor = null;
    _installMarkedFor = null;
    me = null;
    subscription = null;
    notifyListeners();
  }
}
