import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../log.dart';
import '../../update/release_list.dart' show UpdateError;
import '../../update/service_updates.dart';
import '../../vpn/vpn_controller.dart';
import '../platform_api.g.dart' show DeviceIdentity;
import 'ipc.dart';
import 'win32_pipe.dart';

/// [VpnBridge] Windows: служба TayraVpn через именованный канал (docs/08-windows-architecture.md, «Канал»). У службы —
/// `hello`, `status`, `connect`, `disconnect`, `device.set`, `device.clear`, `wg.key` (W1), `device.id`, `feed.state`,
/// `feed.refresh`, `log.read`, `log.retention`, `feed.start` (W2), `boot.connect` (W3), `update.*` (W4, [ServiceUpdates]) и события состояния ([statusEvents], по номеру ленты —
/// [feedEvents]). Остальные команды — [PlatformException] с кодом `not_supported_on_windows` без обращения к службе (в
/// плане); так отказ виден в журнале и на экране, а не теряется. Ленту от интерфейса служба не принимает ([handFeed]):
/// конфиг она берёт по адресу ленты сама (правила проекта, «Windows»); единственное исключение — стартовая лента упаковки
/// бота с подписью панели ([handStartFeed]), которую служба проверяет ключом своей сборки.
///
/// Ошибки — [PlatformException] с кодом, как у моста Pigeon на Android: [VpnController] разбирает их одинаково.
class PipeVpnBridge
    implements VpnBridge, VpnStatusEvents, StartFeedBridge, ServiceUpdates {
  PipeVpnBridge({
    required this.log,
    required this.transport,
    this.eventsRetry = const Duration(seconds: 2),
  });

  /// Мост службы этого компьютера: канал [ipcCmdPipe], сборка интерфейса [build] — в hello.
  factory PipeVpnBridge.windows({required AppLog log, required String build}) =>
      PipeVpnBridge(
        log: log,
        transport: WindowsPipeTransport(build: build),
      );

  final AppLog log;

  /// Канал службы (на Windows — [WindowsPipeTransport]; в тестах — заглушка).
  final PipeTransport transport;

  /// Пауза перед новым подключением к каналу событий после разрыва.
  final Duration eventsRetry;
  String? _serviceBuild;

  /// Срок `feed.refresh`: служба ждёт панель до 20 с (service.FeedTimeout), и ещё запас на канал.
  static const feedRefreshTimeout = Duration(seconds: 30);

  final _owner = ValueNotifier(VpnOwner.unknown);
  final _directNet = ValueNotifier<DirectNetCheck?>(null);
  final _feeds = StreamController<FeedState>.broadcast();

  /// Номер ленты службы (`feed_rev`), по которому лента уже передана [feedEvents]; null — ещё не узнан.
  int? _feedRev;

  /// Последний срок хранения журнала, который интерфейс передавал службе ([setServiceSettings]); null — не передавал.
  /// Пользователь стал владельцем устройства (вход, `device.set`) — срок уходит службе ещё раз: до этого служба могла
  /// отказать (`vpn_not_owner`).
  int? _retentionDays;

  /// «Подключать VPN при включении компьютера» (`vpn_connect_on_boot`), последнее значение от интерфейса: отправляется
  /// службе и тогда, когда этот пользователь стал владельцем устройства. null — интерфейс ещё не передавал.
  bool? _connectOnBoot;

  /// Служба нашла свою запись «Подключать VPN при включении компьютера» повреждённой (ответ `boot.connect`, аудит D1,
  /// решение владельца 03.11.2026); null — повреждения не было. Оболочка Windows показывает уведомление, экран
  /// настроек — строку у настройки ([WindowsShell.watchBootConnect]).
  final bootConnectProblem = ValueNotifier<BootConnectProblem?>(null);

  @override
  ValueListenable<VpnOwner> get owner => _owner;

  /// Итог проверки сети мимо туннеля службой (`direct_net`); null — итога нет или служба недоступна.
  @override
  ValueListenable<DirectNetCheck?> get directNet => _directNet;

  @override
  Stream<FeedState> feedEvents() => _feeds.stream;

  Future<Object?> _call(
    String method, [
    Map<String, Object?>? params,
    Duration? timeout,
  ]) async {
    final PipeCallResult r;
    try {
      r = await transport.call(method, params, timeout: timeout);
    } on IpcError catch (e) {
      throw PlatformException(code: e.code, message: e.message);
    }
    final build = '${r.hello['build']}';
    if (build != _serviceBuild) {
      _serviceBuild = build;
      log.info(
        'vpn service: build $build, core ${r.hello['core']}, ipc protocol ${r.hello['protocol']}, '
        'signed ${r.hello['signed']}',
      );
    }
    return r.result;
  }

  // ---------- Обновление (W4, update.*) ----------

  /// Команда обновления службы; отказ — [UpdateError] с кодом службы, ответ не той формы — `ipc_frame_invalid`.
  Future<ServiceUpdateState> _update(
    String method, [
    Map<String, Object?>? params,
  ]) async {
    final Object? r;
    try {
      r = await _call(method, params);
    } on PlatformException catch (e) {
      throw UpdateError(e.code, e.message ?? e.code);
    }
    try {
      return parseServiceUpdateState(r);
    } on FormatException catch (e) {
      throw UpdateError('ipc_frame_invalid', '$method: ${e.message}');
    }
  }

  @override
  Future<ServiceUpdateState> updateCheck(String channel) =>
      _update('update.check', {'channel': channel});

  @override
  Future<ServiceUpdateState> updateInstall(String channel, int versionCode) =>
      _update('update.install', {
        'channel': channel,
        'version_code': versionCode,
      });

  @override
  Future<ServiceUpdateState> updateCancel() => _update('update.cancel');

  @override
  Future<ServiceUpdateState> updateState() => _update('update.state');

  Future<Map<String, Object?>> _status() async {
    final r = await _call('status');
    if (r is! Map<String, Object?>) {
      throw PlatformException(
        code: 'ipc_frame_invalid',
        message: 'status result is not an object',
      );
    }
    return r;
  }

  /// Отказ команды, которой у службы ещё нет: ошибка будущего (как у моста Pigeon), а не исключение при вызове.
  static Future<T> _unsupported<T>(String what) => Future.error(
    PlatformException(
      code: WindowsCodes.notSupported,
      message:
          '$what is not available in the Windows version yet (docs/08-windows-architecture.md)',
    ),
  );

  /// Разрешения VPN, как у Android (`VpnService.prepare`), у Windows нет: туннель поднимает служба, установленная
  /// администратором. Это не подстановка, а отсутствие шага: ответ «разрешено» и «запрос не нужен».
  @override
  Future<bool> requestPermission() async => true;

  @override
  Future<bool> vpnPermissionNeeded() async => false;

  @override
  Future<VpnStatus> status() async => _adopt(await _status());

  /// Состояние службы → [VpnStatus]; заодно — владелец устройства и номер ленты: лента сменилась — она перечитывается
  /// ([feedEvents]).
  VpnStatus _adopt(Map<String, Object?> data) {
    final st = vpnStatusFromService(data);
    final owner = vpnOwnerFromService(data['owner']);
    if (owner != _owner.value) {
      log.info('vpn service: device owner ${owner.name}');
      _owner.value = owner;
      final days = _retentionDays;
      if (owner == VpnOwner.self && days != null) {
        unawaited(
          _sendRetention(days, 'this windows user became the device owner'),
        );
      }
      final boot = _connectOnBoot;
      if (owner == VpnOwner.self && boot != null) {
        unawaited(
          _sendBootConnect(boot, 'this windows user became the device owner'),
        );
      }
    }
    final direct = directNetFromService(data['direct_net']);
    if (direct != _directNet.value) {
      if (direct?.result != _directNet.value?.result ||
          !listEquals(direct?.blockers, _directNet.value?.blockers)) {
        log.info(
          'vpn service: direct network check ${direct ?? 'none (no check, or the vpn was on since)'}',
        );
      }
      _directNet.value = direct;
    }
    final rev = data['feed_rev'];
    if (rev is! int) {
      throw PlatformException(
        code: 'ipc_frame_invalid',
        message: 'status has no feed_rev',
      );
    }
    if (_feedRev != null && rev != _feedRev && owner == VpnOwner.self) {
      unawaited(_readFeed(rev));
    }
    _feedRev = rev;
    return st;
  }

  /// Новая лента службы → [feedEvents]. Не прочиталась — строка журнала: экраны останутся с прежней до следующей.
  Future<void> _readFeed(int rev) async {
    try {
      _feeds.add(await feedState());
    } on PlatformException catch (e) {
      log.warn('vpn service feed $rev is not read: ${e.code}: ${e.message}');
    }
  }

  /// Состояние службы по каналу событий: первое — сразу после подключения, затем каждое изменение. Разрыв (служба
  /// остановлена, перезапускается) — состояние «служба недоступна» ([VpnController.emptyStatus], `serviceBound` false) и
  /// новая попытка через [eventsRetry]; в журнал — первая неудача и каждая 30-я подряд, восстановление — строкой.
  @override
  Stream<VpnStatus> statusEvents() async* {
    var fails = 0;
    while (true) {
      try {
        await for (final e in transport.events()) {
          if (e['event'] != 'status') {
            log.warn('vpn service events: unknown event ${e['event']}');
            continue;
          }
          if (fails > 0) {
            log.info(
              'vpn service events: connected again after $fails failure(s)',
            );
            fails = 0;
          }
          final data = e['data'];
          if (data is! Map<String, Object?>) {
            throw IpcError('ipc_frame_invalid', 'status event without data');
          }
          yield _adopt(data);
        }
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          'the service closed the events channel',
        );
      } on IpcError catch (e) {
        fails++;
        if (fails == 1 || fails % 30 == 0) {
          log.warn(
            'vpn service events are not available (${e.code}, $fails time(s)): retrying every ${eventsRetry.inSeconds} s: ${e.message}',
          );
        }
      } on PlatformException catch (e) {
        fails++;
        log.warn('vpn service events: ${e.code}: ${e.message}');
      }
      _owner.value = VpnOwner.unknown;
      _directNet.value = null;
      yield VpnController.emptyStatus();
      await Future<void>.delayed(eventsRetry);
    }
  }

  @override
  Future<List<VpnEngine>> engines() async {
    final list = (await _status())['engines'];
    if (list is! List<Object?>) {
      throw PlatformException(
        code: 'ipc_frame_invalid',
        message: 'status has no engines list',
      );
    }
    return [
      for (final e in list)
        if (e case {
          'name': final String name,
          'version': final String version,
          'built': final bool built,
        })
          VpnEngine(name: name, version: version, built: built)
        else
          throw PlatformException(
            code: 'ipc_frame_invalid',
            message: 'engine entry is not {name, version, built}',
          ),
    ];
  }

  /// Источник ленты службе: адрес ленты устройства с токеном (`device.set`; служба хранит его под DPAPI). Резервные
  /// адреса подписок и параметры запроса Android (`sub_endpoints`, `User-Agent`, сроки) служба Windows пока не принимает
  /// — она запрашивает только этот адрес (W2, docs/08); это строка журнала, а не молчание.
  @override
  Future<void> setFeedSource(FeedSource source) async {
    await _call('device.set', {'feed_url': source.configUrl});
    log.info(
      'feed source sent to the vpn service (device ${source.deviceId}); '
      '${source.subEndpoints.length} reserve subscription address(es) are not used by the windows service yet',
    );
  }

  @override
  Future<void> clearFeedSource() => _call('device.clear');

  /// Лента по ETag сейчас (`feed.refresh`): служба спрашивает панель сама; отказ панели — [FeedState.errorCode] с
  /// сохранённой лентой, как у службы Android.
  @override
  Future<FeedState> refreshFeed() async => feedStateFromService(
    await _call('feed.refresh', null, feedRefreshTimeout),
  );

  /// Сохранённая лента службы (`feed.state`) без запроса к панели.
  @override
  Future<FeedState> feedState() async =>
      feedStateFromService(await _call('feed.state'));

  /// Ленту от интерфейса служба Windows не принимает: конфиг, маршруты и адреса она берёт по адресу ленты сама
  /// (docs/08, «Канал»), поэтому запасного пути «лента через интерфейс» на Windows нет — отказ с кодом.
  @override
  Future<FeedState> handFeed(Uint8List body, String? etag) =>
      _unsupported('handFeed');

  /// Стартовая лента упаковки бота с подписью панели (`feed.start`): подпись над этими байтами, адресом ленты устройства
  /// у службы и сроком [expires] служба проверяет ключом своей сборки сама; отказ — код (`start_feed_off`,
  /// `start_feed_signature_invalid`, `start_feed_expired`, `start_feed_invalid`, `feed_source_missing`). Лента больше
  /// [ipcMaxStartFeedBytes] — `start_feed_invalid` до отправки ([feedStartParams]), как ответила бы служба.
  @override
  Future<FeedState> handStartFeed(
    Uint8List body, {
    required int expires,
    required String signature,
  }) async {
    final Map<String, Object?> params;
    try {
      params = feedStartParams(body, expires: expires, signature: signature);
    } on IpcError catch (e) {
      throw PlatformException(code: e.code, message: e.message);
    }
    return feedStateFromService(await _call('feed.start', params));
  }

  /// Идентификатор устройства этого компьютера и его модель (`device.id`): случайный, создан службой один раз (docs/08,
  /// «Устройство на компьютере»).
  Future<DeviceIdentity> deviceIdentity() async {
    final r = await _call('device.id');
    if (r case {'device_id': final String id, 'model': final String model}
        when id.isNotEmpty) {
      return DeviceIdentity(deviceId: id, model: model);
    }
    throw PlatformException(
      code: 'ipc_frame_invalid',
      message: 'device.id result is not {device_id, model}',
    );
  }

  @override
  Future<void> recordConnectFailure(String code) =>
      _unsupported('recordConnectFailure');

  /// «Подключить»: место и вариант служба берёт из выбора в ленте сама (как на Android); ход — событиями.
  @override
  Future<void> connect() => _call('connect');

  @override
  Future<void> disconnect() => _call('disconnect');

  @override
  Future<void> probeAll() => _unsupported('probeAll');

  @override
  Future<void> revert() => _unsupported('revert');

  @override
  Future<List<VpnSwitch>> switchLog() => _unsupported('switchLog');

  /// Журнал службы (`log.read`): файлы `C:\ProgramData\Tayra\log\service.log*` (до 6 МиБ, старые строки — первыми)
  /// или, при «Не хранить», строки этого запуска службы из памяти. Срок `log_retention_days` служба применяет сама
  /// ([setServiceSettings] → `log.retention`; docs/07, «Служба Windows»): строк старше срока в ответе нет.
  @override
  Future<List<String>> serviceLog(int retentionDays) async {
    final r = await _call('log.read');
    if (r case {'lines': final List<Object?> lines}) {
      log.info(
        'vpn service log: ${lines.length} line(s) read (the service applies log_retention_days itself; '
        'the app asks for $retentionDays)',
      );
      return [for (final l in lines) '$l'];
    }
    throw PlatformException(
      code: 'ipc_frame_invalid',
      message: 'log.read result has no lines',
    );
  }

  /// Открытый ключ WireGuard/AmneziaWG от службы (`wg.key`): пару создаёт служба, приватный ключ из неё не выходит.
  @override
  Future<String> wgPublicKey(bool rotate) async {
    final r = await _call('wg.key', {'rotate': rotate});
    if (r case {'public_key': final String key} when key.isNotEmpty) {
      return key;
    }
    throw PlatformException(
      code: 'ipc_frame_invalid',
      message: 'wg.key result has no public_key',
    );
  }

  /// Настройки службы: на Windows из них действуют срок хранения журнала (`log_retention_days`, решение 01.11.2026:
  /// «как в Android, на выбор») — методом `log.retention` — и «Подключать VPN при включении компьютера»
  /// (`vpn_connect_on_boot`, решение 02.11.2026) — методом `boot.connect`; служба хранит их и применяет сама.
  /// Остальные настройки службы Android (проверки во сне, уведомление и проверки блокировок, пауза постоянной VPN) к
  /// службе Windows не относятся — строка журнала, а не молчание (docs/07). VPN компьютера настроил другой пользователь
  /// Windows — ничего не отправляется (у службы — значения владельца), строка журнала.
  @override
  Future<void> setServiceSettings(ServiceSettings settings) async {
    log.info(
      'vpn service settings of android (checks_while_asleep, block_notice, block_checks, always_on_pause) do not '
      'apply to the windows service',
    );
    _retentionDays = settings.logRetentionDays;
    _connectOnBoot = settings.connectOnBoot;
    if (_owner.value == VpnOwner.other) {
      log.info(
        'log_retention_days=${settings.logRetentionDays} and vpn_connect_on_boot=${settings.connectOnBoot} are not '
        'sent: the vpn of this computer belongs to another windows user (the service keeps the settings of the owner)',
      );
      return;
    }
    await _sendRetention(settings.logRetentionDays, 'the setting');
    await _sendBootConnect(settings.connectOnBoot, 'the setting');
  }

  /// `boot.connect` службе; [why] — для журнала. Отказ — как у [_sendRetention].
  Future<void> _sendBootConnect(bool enabled, String why) async {
    final Object? r;
    try {
      r = await _call('boot.connect', {'enabled': enabled});
    } on PlatformException catch (e) {
      if (why == 'the setting') rethrow;
      log.warn(
        'vpn_connect_on_boot=$enabled is not delivered to the vpn service ($why): ${e.code}: ${e.message}',
      );
      return;
    }
    if (r case {'enabled': final bool on, 'changed': final bool changed}) {
      log.info(
        'vpn service connects at windows start: ${on ? 'on' : 'off'} (vpn_connect_on_boot, $why)'
        '${changed ? '' : ': unchanged'}',
      );
      if (r case {'problem': final String problem}) {
        final recovered = r['recovered'] == true;
        log.warn(
          'vpn service: its connect-at-start record was damaged ($problem); it used '
          '${recovered ? 'the last good copy' : 'the default (off)'} and has it written again now',
        );
        bootConnectProblem.value = BootConnectProblem(problem, recovered);
      }
      return;
    }
    throw PlatformException(
      code: 'ipc_frame_invalid',
      message: 'boot.connect result is not {enabled, changed}',
    );
  }

  /// `log.retention` службе; [why] — для журнала. Отказ — [PlatformException] вызывающему ([setServiceSettings]) или
  /// строка журнала (повтор при смене владельца).
  Future<void> _sendRetention(int days, String why) async {
    final Object? r;
    try {
      r = await _call('log.retention', {'days': days});
    } on PlatformException catch (e) {
      if (why == 'the setting') rethrow;
      log.warn(
        'log_retention_days=$days is not delivered to the vpn service ($why): ${e.code}: ${e.message}',
      );
      return;
    }
    if (r case {'days': final int applied, 'changed': final bool changed}) {
      log.info(
        'vpn service log keeps lines for $applied day(s) (log_retention_days, $why)'
        '${changed ? '' : ': unchanged'}',
      );
      return;
    }
    throw PlatformException(
      code: 'ipc_frame_invalid',
      message: 'log.retention result is not {days, changed}',
    );
  }

  @override
  Future<List<VpnBlockReport>> blockReports() => _unsupported('blockReports');

  @override
  Future<void> ackBlockReports(List<String> reportIds) =>
      _unsupported('ackBlockReports');

  @override
  Future<LeakProtection> leakProtection() => _unsupported('leakProtection');
}

/// Состояние службы Windows (`status` и событие `status`, contract/ipc/README.md) → [VpnStatus] интерфейса. Незнакомое
/// состояние или поле не того вида — `ipc_frame_invalid`. Kill switch держит без туннеля (`kill_switch: holding`) —
/// [VpnHold] с причиной `kill_switch` и режимом `blocked`: экран пишет, что интернет закрыт до подключения или
/// «Отключить» (homeKillSwitchHolding); с включения компьютера (`kill_switch_reason: boot_connect`) — причина
/// `kill_switch_boot` (homeKillSwitchBootHolding). Итог применения настроек устройства (`settings_apply`: `at_ms`,
/// `result`, `code`) — [VpnSettingsApply], как у службы Android: его ждёт экран «Настройки устройства».
VpnStatus vpnStatusFromService(Map<String, Object?> s) {
  Never bad(String what) =>
      throw PlatformException(code: 'ipc_frame_invalid', message: what);
  final state = switch (s['state']) {
    'disconnected' => VpnStateKind.disconnected,
    'connecting' => VpnStateKind.connecting,
    'probing' => VpnStateKind.probing,
    'connected' => VpnStateKind.connected,
    'reconnecting' => VpnStateKind.reconnecting,
    'disconnecting' => VpnStateKind.disconnecting,
    'failed' => VpnStateKind.failed,
    final other => bad('unknown service state $other'),
  };
  final code = s['error_code'];
  if (code != null && code is! String) bad('error_code is not a string');
  final variants = s['variants'] ?? const <Object?>[];
  if (variants is! List<Object?>) bad('variants is not a list');
  final action = switch ((state, code)) {
    (VpnStateKind.failed, 'protocol_not_responding') =>
      ManualAction.pickProtocol,
    (VpnStateKind.failed, 'place_not_responding') => ManualAction.pickPlaceAuto,
    (VpnStateKind.failed, _) => ManualAction.retry,
    _ => ManualAction.none,
  };
  final since = s['connected_since_ms'];
  final apply = switch (s['settings_apply']) {
    null => null,
    {'at_ms': final int at, 'result': final String result} && final a
        when a['code'] == null || a['code'] is String =>
      VpnSettingsApply(
        atMillis: at,
        result: result,
        code: a['code'] as String?,
      ),
    _ => bad('settings_apply is not {at_ms, result, code}'),
  };
  return VpnStatus(
    state: state,
    errorCode: state == VpnStateKind.failed ? code as String? : null,
    action: action,
    serviceBound: true,
    current: s['current'] as String?,
    connectedSinceMillis: since is int && since > 0 ? since : null,
    connectStep: s['connect_step'] as String?,
    variants: [
      for (final v in variants)
        if (v case {
          'key': final String key,
          'country': final String country,
          'city': final String city,
          'profile': final String profile,
          'profile_label': final String label,
          'choice_place': final bool place,
          'choice_protocol': final bool protocol,
          'status': final String st,
        })
          VpnVariant(
            key: key,
            node: key.split('/').first,
            country: country,
            city: city,
            profile: profile,
            profileLabel: label,
            choicePlace: place,
            choiceProtocol: protocol,
            status: st,
          )
        else
          bad('variant is not {key, country, city, profile, …}'),
    ],
    protocolPinned: s['protocol_pinned'] == true,
    placePinned: s['place_pinned'] == true,
    settingsApply: apply,
    revertible: false,
    handedOver: false,
    hold: s['kill_switch'] == 'holding'
        ? VpnHold(
            reason: s['kill_switch_reason'] == 'boot_connect'
                ? killSwitchBootHoldReason
                : killSwitchHoldReason,
            mode: 'blocked',
          )
        : null,
  );
}

/// Поле `owner` состояния службы → [VpnOwner]; незнакомое — `ipc_frame_invalid` (интерфейс и служба одной сборки).
VpnOwner vpnOwnerFromService(Object? v) => switch (v) {
  'none' => VpnOwner.none,
  'self' => VpnOwner.self,
  'other' => VpnOwner.other,
  _ => throw PlatformException(
    code: 'ipc_frame_invalid',
    message: 'unknown device owner relation $v',
  ),
};

/// Поле `direct_net` состояния службы → [DirectNetCheck]; поля нет — null (проверки не было или VPN с тех пор
/// подключался). Не той формы или незнакомый итог — `ipc_frame_invalid` (интерфейс и служба одной сборки).
DirectNetCheck? directNetFromService(Object? v) {
  if (v == null) return null;
  Never invalid(String why) => throw PlatformException(
    code: 'ipc_frame_invalid',
    message: 'direct_net: $why',
  );
  if (v is! Map<String, Object?>) invalid('not an object');
  final r = v['result'];
  final result = DirectNetResult.values.where((x) => x.wire == r).firstOrNull;
  if (result == null) invalid('unknown result $r');
  final at = v['at_ms'];
  if (at is! int) invalid('no at_ms');
  final blockers = v['blockers'];
  if (blockers is! List<Object?> || blockers.any((b) => b is! String)) {
    invalid('blockers is not a list of names');
  }
  return DirectNetCheck(
    result: result,
    atMillis: at,
    blockers: List.unmodifiable(blockers.cast<String>()),
  );
}

/// Лента службы (`feed.state`, `feed.refresh`; contract/ipc, `feedResult`) → [FeedState]. Резервных адресов подписок
/// у службы Windows пока нет: `viaReserve` — всегда false (это и есть её ответ, а не подстановка).
FeedState feedStateFromService(Object? r) {
  Never bad(String what) =>
      throw PlatformException(code: 'ipc_frame_invalid', message: what);
  if (r is! Map<String, Object?>) bad('feed result is not an object');
  final body = r['body'];
  final etag = r['etag'];
  final at = r['fetched_at_ms'];
  final fromCache = r['from_cache'];
  final code = r['error_code'];
  if (body != null && body is! String) bad('feed body is not base64');
  if (etag != null && etag is! String) bad('feed etag is not a string');
  if (at != null && at is! int) bad('fetched_at_ms is not an integer');
  if (fromCache is! bool) bad('feed result has no from_cache');
  if (code != null && code is! String) bad('feed error_code is not a string');
  final Uint8List? bytes;
  try {
    bytes = body == null ? null : base64.decode(body as String);
  } on FormatException catch (e) {
    bad('feed body is not base64: ${e.message}');
  }
  return FeedState(
    body: bytes,
    etag: etag as String?,
    fetchedAtMillis: at as int?,
    fromCache: fromCache,
    errorCode: code as String?,
    viaReserve: false,
  );
}

/// Повреждение записи службы «Подключать VPN при включении компьютера» ([PipeVpnBridge.bootConnectProblem]).
class BootConnectProblem {
  const BootConnectProblem(this.reason, this.recovered);

  /// Причина от службы (для журнала; без путей и ключей).
  final String reason;

  /// Служба брала последнюю исправную копию; иначе — значение по умолчанию (выключено) при этом запуске.
  final bool recovered;
}
