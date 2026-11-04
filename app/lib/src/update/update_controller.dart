// Обновление приложения по подписанному списку версий (VPN-system docs/16; docs/07-configuration.md, «Обновления»):
// проверка при запуске и раз в сутки (настройка `update_auto_check`) и по кнопке, скачивание APK своего ABI в кэш с
// прогрессом и отменой (источники по порядку: dl.tayravpn.com, резервное хранилище сборки, копия на адресах панели;
// обрыв или простой — следующий, с докачкой), сверка размера, SHA-256 и сертификата, установка через PackageInstaller. Любой отказ — код
// (docs/05-errors.md, «Обновления») на экране и причина в журнале; VPN этим не затрагивается: обновление не трогает
// службу :vpn, пока Android не начнёт ставить новый APK.
//
// Windows (W4, [service]): проверку, загрузку, сверку и тихий запуск установщика делает служба TayraVpn
// (service_updates.dart; docs/08, «Обновление»), контроллер передаёт ей канал и показывает её состояние теми же фазами
// и экранами; загрузки и установки в интерфейсе нет (он работает без прав администратора).

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import 'package:tayra_api/tayra_api.dart';

import '../log.dart';
import '../settings/local_settings.dart';
import 'apk_check.dart';
import 'bot_apk.dart';
import 'release_list.dart';
import 'service_updates.dart';
import 'update_config.dart';
import 'update_platform.dart';

/// Где обновление: номер последнего принятого списка (откат) и время последней проверки (раз в сутки).
abstract interface class UpdateStore {
  /// 0 — список ещё не принимался.
  Future<int> sequence();
  Future<void> setSequence(int v);
  Future<DateTime?> checkedAt();
  Future<void> setCheckedAt(DateTime t);
}

class MemoryUpdateStore implements UpdateStore {
  int seq = 0;
  DateTime? checked;

  @override
  Future<int> sequence() async => seq;

  @override
  Future<void> setSequence(int v) async => seq = v;

  @override
  Future<DateTime?> checkedAt() async => checked;

  @override
  Future<void> setCheckedAt(DateTime t) async => checked = t;
}

/// Включён ли VPN сейчас (служба подключена, подключается или переподключается): перед установкой это решает, поднимать
/// ли VPN после обновления (настройка `update_reconnect_vpn`).
typedef VpnOn = bool Function();

/// Адреса панели для копии обновлений (`EndpointPool.ranked` списка API): последний ответивший первым. Пусто — копии на
/// панели не спросить (адресов нет).
typedef PanelAddresses = List<EndpointCandidate> Function();

/// Источник списка или APK: имя для журнала (без адреса) и адрес.
typedef _Source = ({String name, Uri url});

enum UpdatePhase {
  /// В сборке нет ключей списка (`RELEASE_LIST_PUBKEYS`): обновления не проверяются.
  off,

  /// Ещё не проверялось.
  idle,
  checking,

  /// Новее установленной версии в канале нет.
  upToDate,

  /// Есть выпуск новее: [UpdateController.release], файл — [UpdateController.file].
  available,
  downloading,

  /// Скачано, сверяется сертификат (PackageManager).
  verifying,

  /// Скачано и сверено: можно ставить.
  ready,

  /// Сессия PackageInstaller открыта (в том числе ждёт подтверждения пользователя).
  installing,
}

class UpdateController extends ChangeNotifier {
  UpdateController({
    required this.config,
    required this._client,
    required this._timeout,
    required this._userAgent,
    required this.store,
    required this.platform,
    required this.settings,
    required this.log,
    required this.installedBuild,
    required this.vpnOn,
    PanelAddresses? panelAddresses,
    this.direct,
    this.service,
    this.servicePoll = const Duration(milliseconds: 500),
    DateTime Function()? now,
  }) : _panel = panelAddresses,
       _now = now ?? DateTime.now,
       _phase = config.enabled || service != null
           ? UpdatePhase.idle
           : UpdatePhase.off;

  /// Сутки между автоматическими проверками.
  static const checkInterval = Duration(hours: 24);

  /// Как часто смотреть, не пора ли проверить (приложение может работать днями): раз в час.
  static const _tick = Duration(hours: 1);

  /// Предел размера файла списка: он — сотни байт; больше — не список.
  static const _maxListBytes = 1 << 20;

  final UpdateConfig config;
  final UpdateStore store;
  final UpdatePlatform platform;
  final LocalSettingsStore settings;
  final AppLog log;

  /// Своя сборка (`appVersionCode`): обновление — только при `version_code` больше.
  final int installedBuild;

  /// Включён ли VPN перед установкой ([install]).
  final VpnOn vpnOn;

  final http.Client _client;

  /// Windows: обновление делает служба (`update.*`); null — Android (контроллер сам скачивает и ставит APK).
  final ServiceUpdates? service;

  /// Как часто спрашивать состояние службы, пока она проверяет или скачивает.
  final Duration servicePoll;

  /// Обновления включены: ключи списка в сборке (Android) или их проверяет служба (Windows; выключены ли они в её
  /// сборке, служба отвечает фазой `off`).
  bool get enabled => config.enabled || service != null;

  /// Запасной путь мимо VPN для списка версий (docs/07, «API мимо VPN»): ни один источник не ответил из-за сети, а VPN
  /// поднят — те же источники через сеть под туннелем. Загрузка APK этим путём не идёт (только через туннель).
  final DirectRoute? direct;

  /// Ожидание ответа (заголовков) источника; между кусками тела — [UpdateConfig.idleTimeout].
  final Duration _timeout;
  final PanelAddresses? _panel;
  final String _userAgent;
  final DateTime Function() _now;

  UpdatePhase _phase;
  ReleaseEntry? _release;
  ChosenFile? _file;
  UpdateError? _error;
  bool _fromReserve = false;
  bool _deliveryFailed = false;
  DateTime? _checkedAt;
  int _received = 0;
  bool _needsPermission = false;
  String? _apkPath;
  Completer<void>? _abort;
  bool _cancelled = false;
  Timer? _timer;
  StreamSubscription<InstallOutcome>? _installSub;
  StreamSubscription<SettingsChange>? _settingsSub;

  UpdatePhase get phase => _phase;
  ReleaseEntry? get release => _release;
  ChosenFile? get file => _file;

  /// Последний отказ (код и причина); новое действие его сбрасывает.
  UpdateError? get error => _error;
  DateTime? get checkedAt => _checkedAt;

  /// Скачано байт (во время [UpdatePhase.downloading]).
  int get received => _received;

  /// Загрузка идёт не с адреса из списка (`dl.tayravpn.com`), а с запасного источника: экран говорит об этом.
  bool get fromReserve => _fromReserve;

  /// Последнее действие не дошло ни до одного источника: список версий не ответил ни с одного адреса или APK не скачался
  /// ни с одного. Экран обновления тогда предлагает APK в Telegram-боте (bot_apk.dart); новое действие сбрасывает.
  bool get deliveryFailed => _deliveryFailed;

  /// ABI для ссылки на бота ([botApkAbi]): файл выбранного выпуска, иначе ABI устройства. ABI устройства не прочитались —
  /// null (бот предложит выбрать), строка в журнале.
  Future<String?> botAbi() async {
    List<String> device = const [];
    if (_file?.abi == null) {
      try {
        device = await platform.deviceAbis();
      } on UpdateError catch (e) {
        log.warn(
          'update: device ABIs are not known for the bot link (${e.code}): the bot asks for the variant',
        );
      }
    }
    return botApkAbi(_file?.abi, device);
  }

  /// «Установка неизвестных приложений» не разрешена: экран объясняет и открывает системные настройки.
  bool get needsPermission => _needsPermission;

  /// Плашка «Доступно обновление» на главном экране.
  bool get offered =>
      _release != null &&
      _file != null &&
      const {
        UpdatePhase.available,
        UpdatePhase.downloading,
        UpdatePhase.verifying,
        UpdatePhase.ready,
        UpdatePhase.installing,
      }.contains(_phase);

  /// Для какого выпуска и языка уже записан выбор языка заметок: строка в журнале — один раз, а не на каждую перерисовку.
  String? _notesLogged;

  /// Заметки предложенного выпуска на языке интерфейса [lang] по правилу [releaseNotesFor] (язык интерфейса, затем en,
  /// затем ru). Взят другой язык или заметок нет — строка в журнале один раз на выпуск и язык.
  ReleaseNotes? notesFor(String lang) {
    final r = _release;
    if (r == null) return null;
    final n = releaseNotesFor(r.notes, lang);
    final mark = '${r.versionCode}/$lang';
    if (_notesLogged != mark) {
      _notesLogged = mark;
      if (r.notes == null) {
        log.info(
          'update: ${r.version} (${r.versionCode}) has no release notes: only the version is shown',
        );
      } else if (n == null) {
        log.warn(
          'update: release notes of ${r.version} have no $lang, en or ru text (${r.notes!.keys.join(', ')}): only the version is shown',
        );
      } else if (n.lang != lang) {
        log.info(
          'update: release notes of ${r.version} have no $lang text: showing ${n.lang}',
        );
      }
    }
    return n;
  }

  bool get _busy => const {
    UpdatePhase.checking,
    UpdatePhase.downloading,
    UpdatePhase.verifying,
    UpdatePhase.installing,
  }.contains(_phase);

  void _set(UpdatePhase p) {
    _phase = p;
    notifyListeners();
  }

  /// Ни один источник не дал [what]: экран обновления предлагает APK в Telegram-боте (запасной путь виден, строка журнала).
  void _offerBot(String what) {
    _deliveryFailed = true;
    log.warn(
      'update: $what did not come from any source: the update screen offers the APK in the Telegram bot',
    );
  }

  void _fail(UpdateError e, UpdatePhase back) {
    _error = e;
    log.warn('update: ${e.code}: ${e.message} (the vpn is not affected)');
    _set(back);
  }

  /// Запуск: старые загрузки удаляются, итоги установки и смена канала слушаются, проверка — сразу (если включена
  /// `update_auto_check`) и затем раз в сутки.
  Future<void> start() async {
    if (!enabled) return;
    _checkedAt = await store.checkedAt();
    if (service == null) {
      await _clearDownloads();
      _installSub = platform.installResults.listen(_onInstall);
    } else {
      log.info(
        'update: the windows service checks, downloads, verifies and starts the installer (update.*); '
        'the app passes the channel and shows the state',
      );
      await _serviceSync();
    }
    _settingsSub = settings.changes.listen((c) {
      if (c.key == 'update_channel' && !_busy) {
        log.info('update: channel is now ${c.value}: checking again');
        unawaited(check());
      }
    });
    _timer = Timer.periodic(_tick, (_) => unawaited(_auto()));
    await _auto(atStart: true);
  }

  Future<void> _auto({bool atStart = false}) async {
    if (!settings.toggle('update_auto_check')) {
      if (atStart) {
        log.info('update: automatic checks are off (update_auto_check=false)');
      }
      return;
    }
    final last = _checkedAt;
    if (!atStart && last != null && _now().difference(last) < checkInterval) {
      return;
    }
    if (_busy || _phase == UpdatePhase.ready) return;
    await check();
  }

  @override
  void dispose() {
    _timer?.cancel();
    unawaited(_installSub?.cancel());
    unawaited(_settingsSub?.cancel());
    super.dispose();
  }

  // ---------- Проверка ----------

  /// Проверить обновления: список с основного адреса, не вышло — с резервного хранилища (строка в журнале). Занято
  /// (идёт проверка, загрузка или установка) — ничего, строка в журнале.
  Future<void> check() async {
    if (!enabled) {
      log.warn('update: check skipped: updates are off in this build');
      return;
    }
    if (_busy) {
      log.info('update: check skipped: ${_phase.name} is in progress');
      return;
    }
    if (service != null) {
      // Служба сказала «выключено» (нет ключей списка в её сборке): проверять нечем, это уже в журнале и на экране.
      if (_phase == UpdatePhase.off) {
        log.info(
          'update: check skipped: updates are off in the windows service build',
        );
        return;
      }
      return _serviceCheck();
    }
    // Не вышло — прежнее состояние (в том числе уже скачанный и сверенный APK).
    final back = _phase;
    _error = null;
    _deliveryFailed = false;
    _set(UpdatePhase.checking);
    final ReleaseList list;
    try {
      list = await _fetchList();
    } on UpdateError catch (e) {
      if (e.code == UpdateCodes.listUnavailable) _offerBot('the version list');
      _fail(e, back);
      return;
    }
    _checkedAt = _now();
    await store.setCheckedAt(_checkedAt!);
    final channel = settings.value('update_channel');
    final r = releaseFor(list, channel);
    if (r == null || r.versionCode <= installedBuild) {
      log.info(
        r == null
            ? 'update: channel $channel has no release'
            : 'update: up to date: $channel has ${r.version} (${r.versionCode}), installed build $installedBuild',
      );
      _release = null;
      _file = null;
      _apkPath = null;
      _set(UpdatePhase.upToDate);
      return;
    }
    final ChosenFile f;
    try {
      f = fileFor(r, await platform.deviceAbis());
    } on UpdateError catch (e) {
      _release = null;
      _file = null;
      _fail(e, UpdatePhase.idle);
      return;
    }
    if (f.abi == null) {
      log.info(
        'update: the list has no per-ABI files: the main APK of ${r.version} is used',
      );
    }
    final same =
        _release?.versionCode == r.versionCode &&
        _file?.file.sha256 == f.file.sha256;
    _release = r;
    _file = f;
    if (!same) _apkPath = null;
    log.info(
      'update: ${r.version} (${r.versionCode}) is available in $channel'
      '${f.abi == null ? '' : ' for ${f.abi}'}, ${f.file.sizeBytes} bytes',
    );
    _set(
      same && back == UpdatePhase.ready
          ? UpdatePhase.ready
          : UpdatePhase.available,
    );
  }

  /// Источники по порядку: основной, резервное хранилище сборки, копия на каждом адресе панели (VPN-system docs/18,
  /// «Копия обновлений Android на панели»). Имя — для журнала: адреса резервного хранилища и панели туда не пишутся.
  List<_Source> _sources(
    String primaryName,
    Uri primary,
    Uri? mirror,
    Uri Function(Uri) panel,
  ) => [
    (name: primaryName, url: primary),
    if (mirror != null) (name: 'mirror', url: mirror),
    for (final c in _panel?.call() ?? const <EndpointCandidate>[])
      (name: 'panel copy ${c.label}', url: panel(c.url)),
  ];

  Future<ReleaseList> _fetchList() async {
    final min = await store.sequence();
    final sources = _sources(
      'primary',
      UpdateConfig.primaryList,
      config.mirrorList,
      UpdateConfig.panelList,
    );
    if (sources.length == 1) {
      log.warn(
        'update: only the primary can be asked: no mirror (RELEASE_MIRROR_URL not set in this build) '
        'and no panel addresses',
      );
    }
    final first = await _listFrom(sources, min, _client, '');
    if (first.list != null) return first.list!;
    final d = direct;
    UpdateError? directVerify;
    if (first.unreachedOnly && d != null && d.active()) {
      log.warn(
        'update: through the vpn none answered; trying the direct network',
      );
      final again = await _listFrom(sources, min, d.client, 'direct network: ');
      if (again.list != null) return again.list!;
      directVerify = again.verifyError;
      log.warn(
        'update: direct network: no source gave a valid list either: the error stays',
      );
    }
    // Отказ проверки важнее «не ответил»: подменённый или старый список пользователь должен увидеть.
    throw directVerify ?? first.verifyError ?? first.last!;
  }

  /// Один проход по [sources] клиентом [client] ([via] — приставка строк журнала). [unreachedOnly] — ни один источник
  /// не ответил из-за сети (тайм-аут, отказ, TLS): только тогда есть смысл в запасном пути.
  Future<
    ({
      ReleaseList? list,
      UpdateError? verifyError,
      UpdateError? last,
      bool unreachedOnly,
    })
  >
  _listFrom(
    List<_Source> sources,
    int min,
    http.Client client,
    String via,
  ) async {
    UpdateError? verifyError;
    UpdateError? last;
    var unreachedOnly = true;
    for (final (i, src) in sources.indexed) {
      try {
        final body = await _getList(src.url, client);
        final l = await verifyReleaseList(
          body,
          trusted: config.keys,
          now: _now().toUtc(),
          minSequence: min,
          note: log.warn,
        );
        if (l.sequence > min) await store.setSequence(l.sequence);
        log.info(
          'update: ${via}version list ${l.sequence} accepted from the ${src.name} '
          '(key ${l.keyId}, valid until ${l.expiresAt.toIso8601String()})',
        );
        return (list: l, verifyError: null, last: null, unreachedOnly: false);
      } on _NoAnswer catch (e) {
        last = e.error;
        log.warn(
          'update: ${via}the version list from the ${src.name} is not accepted (${e.error.code}: ${e.error.message})'
          '${i + 1 < sources.length ? ': trying the ${sources[i + 1].name}' : ': no more sources'}',
        );
      } on UpdateError catch (e) {
        if (e.code != UpdateCodes.listUnavailable) verifyError ??= e;
        last = e;
        unreachedOnly = false;
        log.warn(
          'update: ${via}the version list from the ${src.name} is not accepted (${e.code}: ${e.message})'
          '${i + 1 < sources.length ? ': trying the ${sources[i + 1].name}' : ': no more sources'}',
        );
      }
    }
    return (
      list: null,
      verifyError: verifyError,
      last: last,
      unreachedOnly: unreachedOnly,
    );
  }

  /// Список версий с [url] клиентом [client]. Источник не ответил (сеть, тайм-аут, TLS) — [_NoAnswer]; ответил не
  /// тем — [UpdateError].
  Future<List<int>> _getList(Uri url, http.Client client) async {
    final http.Response r;
    try {
      r = await client
          .get(url, headers: {'User-Agent': _userAgent})
          .timeout(_timeout);
    } on Object catch (e) {
      if (e is! http.ClientException &&
          e is! TimeoutException &&
          e is! SocketException &&
          e is! HandshakeException) {
        rethrow;
      }
      throw _NoAnswer(
        UpdateError(UpdateCodes.listUnavailable, 'no answer: ${e.runtimeType}'),
      );
    }
    if (r.statusCode != 200) {
      throw UpdateError(UpdateCodes.listUnavailable, 'HTTP ${r.statusCode}');
    }
    if (r.bodyBytes.length > _maxListBytes) {
      throw UpdateError(
        UpdateCodes.listInvalid,
        'the version list is ${r.bodyBytes.length} bytes',
      );
    }
    return r.bodyBytes;
  }

  // ---------- Обновление службой (Windows) ----------

  /// Фаза службы → фаза экрана (те же имена).
  static const _servicePhases = {
    'off': UpdatePhase.off,
    'idle': UpdatePhase.idle,
    'checking': UpdatePhase.checking,
    'up_to_date': UpdatePhase.upToDate,
    'available': UpdatePhase.available,
    'downloading': UpdatePhase.downloading,
    'verifying': UpdatePhase.verifying,
    'installing': UpdatePhase.installing,
  };

  /// Состояние службы при запуске интерфейса: выпуск мог быть найден, загрузка — идти (интерфейс перезапускали).
  Future<void> _serviceSync() async {
    try {
      final st = await service!.updateState();
      _applyService(st);
      if (st.phase == 'off') {
        log.warn(
          'update: off in the windows service build (no release list keys or not a CI build)',
        );
      }
      if (const {'checking', 'downloading', 'verifying'}.contains(st.phase)) {
        unawaited(_servicePoll(UpdatePhase.available));
      }
    } on UpdateError catch (e) {
      log.warn(
        'update: the service update state is not readable (${e.code}): ${e.message}',
      );
    }
  }

  /// Подпись предложенного выпуска Windows (`signed` или `unsigned`); null — не Windows или выпуска нет.
  String? get authenticode => _authenticode;
  String? _authenticode;

  void _applyService(ServiceUpdateState st) {
    final r = st.release;
    _authenticode = r?.authenticode;
    if (r == null) {
      _release = null;
      _file = null;
    } else {
      _release = ReleaseEntry(
        version: r.version,
        versionCode: r.versionCode,
        published: r.published,
        // Адреса служба не отдаёт: установщик скачивает она сама; файл — только размер и SHA-256 для экрана.
        main: ReleaseFile(
          url: Uri.parse('$releaseDownloadOrigin/windows/'),
          sizeBytes: r.sizeBytes,
          sha256: r.sha256,
        ),
        signingCertSha256: '',
        abis: null,
        notes: r.notes,
      );
      _file = ChosenFile(_release!.main, null);
    }
    _received = st.received;
    _fromReserve = st.fromMirror;
    final checked = st.checkedAt;
    if (checked != null && checked != _checkedAt) {
      _checkedAt = checked;
      unawaited(store.setCheckedAt(checked));
    }
    _phase = _servicePhases[st.phase]!;
    notifyListeners();
  }

  /// Спрашивать состояние службы, пока она занята; отказ службы — код на экране, фаза — та, что вернула служба.
  /// Служба пропала во время установки — так и должно быть: установщик её остановил (строка журнала).
  Future<void> _servicePoll(UpdatePhase back) async {
    const busy = {'checking', 'downloading', 'verifying'};
    while (true) {
      await Future<void>.delayed(servicePoll);
      final ServiceUpdateState st;
      try {
        st = await service!.updateState();
      } on UpdateError catch (e) {
        if (_phase == UpdatePhase.installing) {
          log.info(
            'update: the service is not reachable while the installer runs (${e.code}): expected, it restarts after the install',
          );
          return;
        }
        _fail(e, back);
        return;
      }
      _applyService(st);
      if (busy.contains(st.phase)) continue;
      final e = st.error;
      if (e != null) {
        _error = e;
        log.warn(
          'update: ${e.code}: ${e.message} (the service, the vpn is not affected)',
        );
        notifyListeners();
      }
      return;
    }
  }

  Future<void> _serviceCheck() async {
    final back = _phase;
    _error = null;
    _deliveryFailed = false;
    final channel = settings.value('update_channel');
    _set(UpdatePhase.checking);
    try {
      _applyService(await service!.updateCheck(channel));
    } on UpdateError catch (e) {
      _fail(e, back == UpdatePhase.checking ? UpdatePhase.idle : back);
      return;
    }
    await _servicePoll(back);
    final r = _release;
    log.info(
      r == null
          ? 'update: the service checked $channel: ${_phase.name}'
          : 'update: the service offers ${r.version} (${r.versionCode}) in $channel, ${r.main.sizeBytes} bytes',
    );
  }

  /// «Установить» на Windows: служба скачивает, сверяет и запускает установщик того выпуска, что показала проверка.
  Future<void> _serviceInstall(ReleaseEntry r) async {
    _error = null;
    _received = 0;
    final channel = settings.value('update_channel');
    _set(UpdatePhase.downloading);
    try {
      _applyService(await service!.updateInstall(channel, r.versionCode));
    } on UpdateError catch (e) {
      _fail(e, UpdatePhase.available);
      return;
    }
    await _servicePoll(UpdatePhase.available);
    if (_phase == UpdatePhase.installing) {
      log.info(
        'update: the installer of ${r.version} (${r.versionCode}) is started by the service: Tayra closes '
        'during the install, the vpn comes back by itself',
      );
    }
  }

  // ---------- Загрузка ----------

  /// Скачать APK выбранного выпуска в кэш (`cacheDir/updates`): с адреса из списка, не вышло — тот же путь на
  /// резервном хранилище, затем в копии на каждом адресе панели (строка в журнале на каждый переход). Обрыв или простой
  /// (нет байтов [UpdateConfig.idleTimeout]) — следующий источник, с докачкой по Range, если он её поддерживает.
  /// Размер и SHA-256 сверяются, затем сертификат и версия; не совпало — файл удаляется, ошибка с кодом.
  Future<void> download() async {
    final r = _release;
    final f = _file;
    if (r == null || f == null || _busy) {
      log.warn('update: download skipped (${_phase.name})');
      return;
    }
    if (service != null) return _serviceInstall(r);
    _error = null;
    _needsPermission = false;
    _cancelled = false;
    _received = 0;
    _fromReserve = false;
    _deliveryFailed = false;
    _set(UpdatePhase.downloading);
    final String path;
    try {
      path = await _target(r, f);
    } on UpdateError catch (e) {
      _fail(e, UpdatePhase.available);
      return;
    }
    final part = _Partial(File('$path.part'));
    final url = f.file.url;
    final sources = _sources(
      'list address',
      url,
      config.mirrorOf(url),
      (origin) => UpdateConfig.panelFileOf(origin, url),
    );
    UpdateError? failure;
    for (final (i, src) in sources.indexed) {
      if (i > 0 && !_fromReserve) {
        _fromReserve = true;
        notifyListeners();
      }
      try {
        await _fetchFile(src, part, f.file);
        failure = null;
        break;
      } on _Cancelled {
        await _delete(part.file);
        log.info('update: download cancelled by the user');
        _received = 0;
        _fromReserve = false;
        _set(UpdatePhase.available);
        return;
      } on UpdateError catch (e) {
        failure = e;
        // Файл не сошёлся — с начала; обрыв или простой — следующий источник продолжит с того же места.
        if (e.code != UpdateCodes.downloadFailed) await part.reset(_delete);
        log.warn(
          'update: the APK from the ${src.name} failed (${e.code}: ${e.message})'
          '${i + 1 < sources.length ? ': trying the ${sources[i + 1].name}${part.got > 0 ? ' from byte ${part.got}' : ''}' : ': no more sources'}',
        );
      }
    }
    _fromReserve = false;
    if (failure != null) {
      await _delete(part.file);
      _offerBot('the APK');
      _fail(failure, UpdatePhase.available);
      return;
    }
    final apk = File(path);
    try {
      await part.file.rename(path);
    } on FileSystemException catch (e) {
      await _delete(part.file);
      _fail(
        UpdateError(
          UpdateCodes.storageFailed,
          'rename: ${e.osError?.message ?? e.message}',
        ),
        UpdatePhase.available,
      );
      return;
    }
    _set(UpdatePhase.verifying);
    try {
      checkApk(await platform.inspectApk(path), r);
    } on UpdateError catch (e) {
      await _delete(apk);
      _fail(e, UpdatePhase.available);
      return;
    }
    _apkPath = path;
    log.info(
      'update: ${r.version} (${r.versionCode}) downloaded and checked: size, sha256 and signing certificate match',
    );
    _set(UpdatePhase.ready);
  }

  /// Путь файла в папке загрузок; прежние файлы удаляются.
  Future<String> _target(ReleaseEntry r, ChosenFile f) async {
    final dir = Directory(await platform.updateDir());
    try {
      await dir.create(recursive: true);
      await _clearDownloads(dir: dir);
    } on FileSystemException catch (e) {
      throw UpdateError(
        UpdateCodes.storageFailed,
        'update folder: ${e.osError?.message ?? e.message}',
      );
    }
    // Разделитель ОС: на Windows (тесты в CI) список файлов папки — с «\», путь должен совпадать с ним.
    return '${dir.path}${Platform.pathSeparator}tayra-${r.version}-${r.versionCode}-${f.abi ?? 'main'}.apk';
  }

  /// Один источник: [part] уже содержит [_Partial.got] байт — тогда запрос с `Range: bytes=got-`; ответ 206 с тем же
  /// началом — дописывается, 200 — источник докачку не поддерживает, файл — с начала (строка в журнале). Нет байтов
  /// дольше [UpdateConfig.idleTimeout] — `update_download_failed`, уже скачанное остаётся для следующего источника.
  Future<void> _fetchFile(_Source src, _Partial part, ReleaseFile want) async {
    final abort = _abort = Completer<void>();
    final req = http.AbortableRequest(
      'GET',
      src.url,
      abortTrigger: abort.future,
    )..headers['User-Agent'] = _userAgent;
    final from = part.got;
    if (from > 0) req.headers['Range'] = 'bytes=$from-';
    IOSink? sink;
    try {
      final resp = await _client.send(req).timeout(_timeout);
      if (from > 0 && resp.statusCode == 206) {
        final start = _rangeStart(resp.headers['content-range']);
        if (start != from) {
          throw UpdateError(
            UpdateCodes.downloadFailed,
            'Content-Range starts at $start, not at $from',
          );
        }
        log.info(
          'update: the ${src.name} continues the download from byte $from of ${want.sizeBytes}',
        );
      } else if (resp.statusCode == 200) {
        if (from > 0) {
          log.info(
            'update: the ${src.name} does not resume downloads: starting the file again',
          );
          await part.reset(_delete);
        }
      } else {
        throw UpdateError(
          UpdateCodes.downloadFailed,
          'HTTP ${resp.statusCode}',
        );
      }
      try {
        sink = part.file.openWrite(
          mode: part.got > 0 ? FileMode.append : FileMode.write,
        );
      } on FileSystemException catch (e) {
        throw UpdateError(
          UpdateCodes.storageFailed,
          e.osError?.message ?? e.message,
        );
      }
      var shown = -1;
      final idle = config.idleTimeout;
      await for (final chunk in resp.stream.timeout(
        idle,
        onTimeout: (s) {
          // Соединение закрывается сразу: зависший источник не держит его до тайм-аута ОС.
          if (!abort.isCompleted) abort.complete();
          s.addError(_Idle(idle));
        },
      )) {
        if (_cancelled) throw _Cancelled();
        if (part.got + chunk.length > want.sizeBytes) {
          throw UpdateError(
            UpdateCodes.sizeMismatch,
            'more than ${want.sizeBytes} bytes',
          );
        }
        part.add(chunk);
        sink.add(chunk);
        _received = part.got;
        final pct = part.got * 100 ~/ want.sizeBytes;
        if (pct != shown) {
          shown = pct;
          notifyListeners();
        }
      }
      if (_cancelled) throw _Cancelled();
      await sink.flush();
      await sink.close();
      sink = null;
      if (part.got != want.sizeBytes) {
        throw UpdateError(
          UpdateCodes.sizeMismatch,
          '${part.got} bytes, the list has ${want.sizeBytes}',
        );
      }
      final sum = part.finish();
      if (sum != want.sha256) {
        throw UpdateError(
          UpdateCodes.hashMismatch,
          'sha256 $sum, the list has ${want.sha256}',
        );
      }
    } on UpdateError {
      rethrow;
    } on _Cancelled {
      rethrow;
    } on _Idle catch (e) {
      throw UpdateError(
        UpdateCodes.downloadFailed,
        'no data for ${e.after.inSeconds} s (UPDATE_DOWNLOAD_IDLE_SECONDS)',
      );
    } on FileSystemException catch (e) {
      throw UpdateError(
        UpdateCodes.storageFailed,
        e.osError?.message ?? e.message,
      );
    } on Object catch (e) {
      if (_cancelled) throw _Cancelled();
      if (e is! http.ClientException &&
          e is! TimeoutException &&
          e is! SocketException &&
          e is! HandshakeException &&
          e is! HttpException) {
        rethrow;
      }
      throw UpdateError(
        UpdateCodes.downloadFailed,
        'connection: ${e.runtimeType}',
      );
    } finally {
      _abort = null;
      try {
        // Записанное остаётся на диске: следующий источник продолжит с [_Partial.got].
        await sink?.close();
      } on FileSystemException catch (e) {
        // Файл неполный и удаляется вызывающим; ошибку закрытия — в журнал.
        log.warn('update: closing the partial download failed: ${e.message}');
      }
    }
  }

  /// Начало диапазона из `Content-Range: bytes 100-199/200`; не разбирается — -1.
  static int _rangeStart(String? v) {
    final m = RegExp(r'^bytes (\d+)-\d+/(\d+|\*)$').firstMatch(v?.trim() ?? '');
    return m == null ? -1 : int.parse(m.group(1)!);
  }

  /// Отменить загрузку: файл удаляется, выпуск остаётся предложенным.
  void cancel() {
    if (_phase != UpdatePhase.downloading) return;
    final svc = service;
    if (svc != null) {
      unawaited(
        svc.updateCancel().then(
          (_) => log.info('update: download cancelled by the user'),
          onError: (Object e) =>
              log.warn('update: the service did not cancel the download: $e'),
        ),
      );
      return;
    }
    _cancelled = true;
    final a = _abort;
    if (a != null && !a.isCompleted) a.complete();
  }

  Future<void> _delete(File f) async {
    try {
      if (await f.exists()) await f.delete();
    } on FileSystemException catch (e) {
      log.warn(
        'update: ${f.uri.pathSegments.last} is not deleted: ${e.message}',
      );
    }
  }

  /// Удаляет файлы прежних загрузок (после установки или отмены); число — в журнал.
  Future<void> _clearDownloads({Directory? dir}) async {
    try {
      final d = dir ?? Directory(await platform.updateDir());
      if (!await d.exists()) return;
      var n = 0;
      await for (final e in d.list()) {
        if (e is File) {
          await e.delete();
          n++;
        }
      }
      if (n > 0) log.info('update: $n old download file(s) removed');
    } on UpdateError catch (e) {
      log.warn('update: old downloads are not removed (${e.code})');
    } on FileSystemException catch (e) {
      log.warn('update: old downloads are not removed: ${e.message}');
    }
  }

  // ---------- Установка ----------

  /// Поставить скачанный APK. «Установка неизвестных приложений» не разрешена — [needsPermission] (экран объясняет и
  /// открывает настройки), установки нет.
  Future<void> install() async {
    final path = _apkPath;
    if (_phase != UpdatePhase.ready || path == null) {
      log.warn('update: install skipped (${_phase.name})');
      return;
    }
    _error = null;
    final bool allowed;
    try {
      allowed = await platform.canInstallPackages();
    } on UpdateError catch (e) {
      _fail(e, UpdatePhase.ready);
      return;
    }
    if (!allowed) {
      log.info(
        'update: installing unknown apps is not allowed for Tayra: the explanation and Android settings are offered',
      );
      _needsPermission = true;
      notifyListeners();
      return;
    }
    _needsPermission = false;
    // VPN после установки: включён сейчас и настройка разрешает — служба поднимет его сама (PackageReplacedReceiver).
    final on = vpnOn();
    final setting = settings.toggle('update_reconnect_vpn');
    final reconnect = on && setting;
    log.info(
      'update: the vpn is ${on ? 'on' : 'off'} before the install, update_reconnect_vpn=$setting: '
      '${reconnect ? 'it reconnects after the update' : 'it stays off after the update'}',
    );
    _set(UpdatePhase.installing);
    try {
      final id = await platform.installApk(path, reconnectVpn: reconnect);
      log.info('update: install session $id committed');
    } on UpdateError catch (e) {
      _fail(e, UpdatePhase.ready);
    }
  }

  /// Открыть системный экран «Установка неизвестных приложений».
  Future<void> openInstallSettings() async {
    try {
      await platform.openInstallSettings();
      log.info('update: android settings for installing unknown apps opened');
    } on UpdateError catch (e) {
      _fail(e, _phase);
    }
  }

  /// После возврата из настроек: разрешение могли дать.
  Future<void> recheckPermission() async {
    if (!_needsPermission) return;
    try {
      if (await platform.canInstallPackages()) {
        log.info('update: installing unknown apps is allowed now');
        _needsPermission = false;
        notifyListeners();
      }
    } on UpdateError catch (e) {
      log.warn('update: install permission is not readable (${e.code})');
    }
  }

  void _onInstall(InstallOutcome o) {
    switch (o.code) {
      case 'success':
        // Обычно сюда не доходит: Android останавливает процессы приложения, чтобы заменить его.
        log.info('update: install session ${o.sessionId} succeeded');
        _apkPath = null;
        _release = null;
        _file = null;
        _set(UpdatePhase.upToDate);
      case 'pending_user_action':
        log.info(
          'update: install session ${o.sessionId} waits for the user to confirm',
        );
        if (_phase != UpdatePhase.installing) _set(UpdatePhase.installing);
      default:
        final keep =
            o.code == UpdateCodes.installAborted ||
            o.code == UpdateCodes.installStorage ||
            o.code == UpdateCodes.installBlocked ||
            // Файл в порядке: после выключения Автоблокировщика «Установить» — тот же файл.
            o.code == UpdateCodes.installBlockedAutoBlocker;
        final e = UpdateError(
          UpdateCodes.all.contains(o.code) ? o.code : UpdateCodes.installFailed,
          'session ${o.sessionId}: ${o.code} ${o.message ?? ''}'.trim(),
        );
        if (keep) {
          _fail(e, UpdatePhase.ready);
        } else {
          // Файл Android не принял: удаляется, выпуск остаётся — его можно скачать снова.
          final p = _apkPath;
          _apkPath = null;
          if (p != null) unawaited(_delete(File(p)));
          _fail(e, UpdatePhase.available);
        }
    }
  }
}

class _Cancelled implements Exception {}

/// Нет байтов дольше [after] (`UPDATE_DOWNLOAD_IDLE_SECONDS`).
class _Idle implements Exception {
  _Idle(this.after);

  final Duration after;
}

/// Скачанная часть APK: файл `.part`, сколько байт в нём и SHA-256 этих байт (продолжается при докачке с другого
/// источника).
class _Partial {
  _Partial(this.file) {
    _start();
  }

  final File file;
  int got = 0;
  late _DigestSink _digest;
  late ByteConversionSink _hash;

  void _start() {
    _digest = _DigestSink();
    _hash = crypto.sha256.startChunkedConversion(_digest);
  }

  void add(List<int> chunk) {
    _hash.add(chunk);
    got += chunk.length;
  }

  /// SHA-256 всего файла (hex); после этого [add] больше не вызывается.
  String finish() {
    _hash.close();
    return _digest.value.toString();
  }

  /// С начала: файл удаляется, сумма — заново.
  Future<void> reset(Future<void> Function(File) delete) async {
    await delete(file);
    got = 0;
    _start();
  }
}

class _DigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _value;

  crypto.Digest get value => _value!;

  @override
  void add(crypto.Digest data) => _value = data;

  @override
  void close() {}
}

/// Источник списка версий не ответил (сеть, тайм-аут, TLS): [error] — что получит вызывающий, если путей больше нет.
class _NoAnswer implements Exception {
  _NoAnswer(this.error);

  final UpdateError error;
}
