// Резервные адреса API и ссылок-подписок (VPN-system docs/12, «Резервные адреса»; docs/18, `CLIENT_API_ENDPOINTS`,
// `CLIENT_SUB_ENDPOINTS`; план #91, Ф2-4). Список — зашитый в сборку (`TAYRA_API_URLS`) и последний полученный из
// `GET /v1/config` (`api_endpoints`, `sub_endpoints`; хранится между запусками). Порядок перебора:
//
//   - последний ответивший адрес — первым, затем остальные по порядку списка: полученные (основной первым), потом
//     зашитые в сборку, которых среди полученных нет;
//   - последний ответивший — резервный, а с последней попытки основного прошло [EndpointPool.primaryRetry] — первым
//     идёт основной (возврат на основной), за ним прежний резервный;
//   - адрес не ответил (сеть, тайм-аут, TLS) — следующий; ответ сервера с любым статусом — это ответ, и перебор на нём
//     кончается: код ошибки сервера на другом адресе был бы тем же.
//
// В журнал — номер адреса в списке и откуда он (сборка или /v1/config), без самого адреса: журнал выгружается в
// поддержку, а резервный домен не публикуется (docs/07-configuration.md, «Резервные адреса»).

/// Что за адреса: origin API или базовые адреса ссылок-подписок (`<база>/sub/<токен>`).
enum EndpointKind { api, sub }

/// Сохранённое состояние списка: полученные из `/v1/config` адреса и последний ответивший с временем, когда он им
/// стал. Адреса — не секрет (их получает каждый клиент), но и в журнал не пишутся.
class EndpointState {
  EndpointState({required this.received, this.preferred, this.preferredSince});

  final List<Uri> received;
  final Uri? preferred;
  final DateTime? preferredSince;

  Map<String, Object?> toJson() => {
    'received': [for (final u in received) u.toString()],
    'preferred': ?preferred?.toString(),
    'preferred_since': ?preferredSince?.toUtc().toIso8601String(),
  };

  /// Испорченная запись — [FormatException]: вызывающий пишет её в журнал и начинает с зашитого списка.
  factory EndpointState.fromJson(Object? json) {
    if (json is! Map<String, Object?>) {
      throw const FormatException('endpoint state is not an object');
    }
    final r = json['received'];
    if (r is! List || r.any((x) => x is! String)) {
      throw const FormatException('endpoint state: received is not a list');
    }
    final p = json['preferred'];
    final since = json['preferred_since'];
    if ((p != null && p is! String) || (since != null && since is! String)) {
      throw const FormatException('endpoint state: preferred is not a string');
    }
    return EndpointState(
      received: [for (final s in r.cast<String>()) Uri.parse(s)],
      preferred: p == null ? null : Uri.parse(p as String),
      preferredSince: since == null ? null : DateTime.parse(since as String),
    );
  }
}

/// Хранилище состояния списка (в приложении — SharedPreferences, в тестах — память).
abstract interface class EndpointStore {
  Future<EndpointState?> read();
  Future<void> write(EndpointState state);
}

class MemoryEndpointStore implements EndpointStore {
  MemoryEndpointStore([this.state]);

  EndpointState? state;

  @override
  Future<EndpointState?> read() async => state;

  @override
  Future<void> write(EndpointState s) async => state = s;
}

/// Запись журнала списка адресов: [warn] — переход на запасной путь или отказ.
typedef EndpointLog = void Function(String message, {bool warn});

/// Адрес-кандидат для одного запроса: сам адрес, его номер (с 1) и источник — для журнала.
class EndpointCandidate {
  EndpointCandidate(this.url, this.index, this.total, this.fromConfig);

  final Uri url;
  final int index;
  final int total;
  final bool fromConfig;

  bool get primary => index == 1;

  /// «#2/3 (reserve, /v1/config)» — без самого адреса.
  String get label =>
      '#$index/$total (${primary ? 'primary' : 'reserve'}, ${fromConfig ? '/v1/config' : 'build'})';
}

/// Список адресов одного вида с порядком перебора (см. начало файла).
class EndpointPool {
  EndpointPool({
    required this.kind,
    required List<Uri> builtIn,
    required this.primaryRetry,
    this.store,
    EndpointLog? log,
    DateTime Function()? clock,
  }) : builtIn = [for (final u in builtIn) normalize(u)],
       _log = log ?? _noLog,
       _clock = clock ?? DateTime.now;

  /// Один адрес без хранилища — для тестов и вызовов, где запасного пути нет.
  factory EndpointPool.single(
    Uri url, {
    EndpointKind kind = EndpointKind.api,
  }) => EndpointPool(
    kind: kind,
    builtIn: [url],
    primaryRetry: const Duration(minutes: 10),
  );

  final EndpointKind kind;

  /// Зашитые в сборку (для API — `TAYRA_API_URLS`; для подписок — пусто, их база — в адресе ленты устройства).
  final List<Uri> builtIn;

  /// Через сколько после последней попытки основного адреса пробовать его снова (`TAYRA_API_PRIMARY_RETRY_MINUTES`).
  final Duration primaryRetry;
  final EndpointStore? store;
  final EndpointLog _log;
  final DateTime Function() _clock;

  var _received = <Uri>[];
  Uri? _preferred;
  DateTime? _preferredSince;
  DateTime? _primaryTriedAt;
  EndpointCandidate? _lastOk;
  var _allFailed = false;

  /// Изменилось то, что видно на экране ([usingReserve], [allFailed]).
  void Function()? onChanged;

  static void _noLog(String message, {bool warn = false}) {}

  /// Адрес без завершающего «/», запроса и фрагмента: так одинаковые адреса совпадают.
  static Uri normalize(Uri u) {
    var path = u.path;
    while (path.endsWith('/')) {
      path = path.substring(0, path.length - 1);
    }
    return Uri(
      scheme: u.scheme.toLowerCase(),
      host: u.host.toLowerCase(),
      port: u.hasPort ? u.port : null,
      path: path,
    );
  }

  /// Полученные из `/v1/config` (основной первым).
  List<Uri> get received => List.unmodifiable(_received);

  /// Последний ответ пришёл с резервного адреса (не первого в списке) — пометка на экране.
  bool get usingReserve => _lastOk != null && !_lastOk!.primary;

  /// Последний запрос не дошёл ни до одного адреса — экран предлагает подключить VPN по сохранённой ленте.
  bool get allFailed => _allFailed;

  /// Состояние из хранилища; испорчено или не читается — строка в журнале и зашитый список.
  Future<void> load() async {
    final s = store;
    if (s == null) return;
    try {
      final st = await s.read();
      if (st == null) return;
      _received = _valid(st.received, 'stored');
      _preferred = st.preferred == null ? null : normalize(st.preferred!);
      _preferredSince = st.preferredSince;
      _log(
        '${kind.name} addresses: ${_received.length} stored from /v1/config, '
        '${builtIn.length} in the build'
        '${_preferred == null ? '' : ', last answered ${_labelOf(_preferred!)}'}',
      );
    } on Object catch (e) {
      _log(
        '${kind.name} address state is not readable ($e): starting with the build list',
        warn: true,
      );
    }
  }

  /// Все адреса по порядку списка: полученные, затем зашитые (без повторов), затем [extra] (у подписок — база адреса
  /// ленты устройства).
  List<EndpointCandidate> all({List<Uri> extra = const []}) {
    final seen = <String>{};
    final out = <(Uri, bool)>[];
    void add(Uri u, bool fromConfig) {
      final n = normalize(u);
      if (seen.add(n.toString())) out.add((n, fromConfig));
    }

    for (final u in _received) {
      add(u, true);
    }
    for (final u in builtIn) {
      add(u, false);
    }
    for (final u in extra) {
      add(u, false);
    }
    return [
      for (var i = 0; i < out.length; i++)
        EndpointCandidate(out[i].$1, i + 1, out.length, out[i].$2),
    ];
  }

  /// Порядок перебора для следующего запроса (см. начало файла).
  List<EndpointCandidate> order({List<Uri> extra = const []}) {
    final list = all(extra: extra);
    if (list.isEmpty) return list;
    final pref = _preferred;
    if (pref == null) return list;
    final i = list.indexWhere((c) => c.url == pref);
    if (i < 0) {
      _log(
        '${kind.name}: the last answered address is no longer in the list: starting with the primary',
        warn: true,
      );
      _setPreferred(null);
      return list;
    }
    if (i == 0) return list;
    final p = list[i];
    final rest = [
      for (final c in list)
        if (c.url != pref) c,
    ];
    final now = _clock();
    final since = _primaryTriedAt ?? _preferredSince ?? now;
    if (now.difference(since) >= primaryRetry) {
      _primaryTriedAt = now;
      _log(
        '${kind.name}: ${primaryRetry.inMinutes} min on ${p.label}: trying the primary first again',
      );
      return [rest.first, p, ...rest.skip(1)];
    }
    return [p, ...rest];
  }

  /// Порядок для запросов не к API, которые состояние списка не меняют (копия обновлений приложения на панели,
  /// `/dl/android/…`): последний ответивший адрес первым, затем остальные по порядку списка. Без побочных действий —
  /// без возврата на основной по [primaryRetry] и без записи в журнал: иначе такой запрос сбивал бы перебор адресов API.
  List<EndpointCandidate> ranked() {
    final list = all();
    final pref = _preferred;
    final i = pref == null ? -1 : list.indexWhere((c) => c.url == pref);
    if (i <= 0) return list;
    return [
      list[i],
      for (final c in list)
        if (c.url != pref) c,
    ];
  }

  /// Адрес ответил (любым статусом). Перешли на другой — строка в журнале и сохранение.
  void succeeded(EndpointCandidate c, {required int failedBefore}) {
    final changed = _preferred != c.url && !(c.primary && _preferred == null);
    if (changed) {
      if (c.primary) {
        _log('${kind.name}: back on the primary address ${c.label}');
        _setPreferred(null);
      } else {
        _log(
          '${kind.name}: using ${c.label} after $failedBefore address(es) did not answer',
          warn: true,
        );
        _setPreferred(c.url);
      }
    } else if (failedBefore > 0 && !c.primary) {
      // Основной снова не ответил, прежний резервный ответил: следующая попытка основного — через primaryRetry.
      _log(
        '${kind.name}: the primary still does not answer: staying on ${c.label}',
      );
    }
    final wasReserve = usingReserve;
    final wasAllFailed = _allFailed;
    _lastOk = c;
    _allFailed = false;
    if (wasReserve != usingReserve || wasAllFailed) onChanged?.call();
  }

  /// Адрес ответил по запасному пути мимо VPN (TayraApi.direct): порядок перебора не меняется — он про путь через
  /// туннель; «ни один адрес не отвечает» ([allFailed]) снимается — сервис доступен.
  void answeredDirect(EndpointCandidate c, String what) {
    _log('${kind.name}: ${c.label} answered on the direct network ($what)');
    if (_allFailed) {
      _allFailed = false;
      onChanged?.call();
    }
  }

  /// Строка в журнале от имени списка (запасной путь не применим к запросу).
  void warn(String message) => _log('${kind.name}: $message', warn: true);

  /// Адрес не ответил — следующий.
  void failed(EndpointCandidate c, String reason, {required bool last}) {
    _log(
      '${kind.name}: ${c.label} did not answer ($reason)${last ? '' : ': trying the next address'}',
      warn: true,
    );
  }

  /// Ни один адрес не ответил.
  void exhausted(int tried) {
    _log('${kind.name}: none of $tried address(es) answered', warn: true);
    if (!_allFailed) {
      _allFailed = true;
      onChanged?.call();
    }
  }

  /// Запрос не повторяется на другом адресе (POST без ответа мог быть выполнен), но следующий начнётся со следующего
  /// адреса после [c]: так повтор пользователя не упирается в тот же недоступный адрес.
  void skipAfterTimeout(EndpointCandidate c, List<EndpointCandidate> order) {
    final i = order.indexWhere((x) => x.url == c.url);
    if (i < 0 || i + 1 >= order.length) {
      exhausted(order.length);
      return;
    }
    final next = order[i + 1];
    _log(
      '${kind.name}: ${c.label} timed out on a request that is not repeated: the next request starts with ${next.label}',
      warn: true,
    );
    _setPreferred(next.primary ? null : next.url);
  }

  /// Адреса из `GET /v1/config`: не `https` — пропускаются со строкой в журнале (приложение ходит только по HTTPS);
  /// изменились — строка в журнале и сохранение. Пустой список — прежний остаётся (так отвечают только сборки панели без
  /// конфигурации, VPN-system OpenAPI).
  void setReceived(List<Uri> urls) {
    if (urls.isEmpty) {
      _log(
        '${kind.name}: /v1/config has no addresses: keeping ${_received.length} received earlier',
        warn: true,
      );
      return;
    }
    final valid = _valid(urls, '/v1/config');
    if (valid.isEmpty) return;
    final same =
        valid.length == _received.length &&
        [for (var i = 0; i < valid.length; i++) valid[i] == _received[i]]
            .every((x) => x);
    if (same) return;
    _log(
      '${kind.name}: ${valid.length} address(es) from /v1/config (were ${_received.length})',
    );
    _received = valid;
    _save();
  }

  List<Uri> _valid(List<Uri> urls, String from) {
    final out = <Uri>[];
    for (var i = 0; i < urls.length; i++) {
      final u = urls[i];
      if (u.scheme.toLowerCase() != 'https' || u.host.isEmpty) {
        _log(
          '${kind.name}: address #${i + 1} from $from is not https: skipped',
          warn: true,
        );
        continue;
      }
      final n = normalize(u);
      if (kind == EndpointKind.api && n.path.isNotEmpty) {
        _log(
          '${kind.name}: address #${i + 1} from $from has a path: skipped (an API address is an origin)',
          warn: true,
        );
        continue;
      }
      out.add(n);
    }
    return out;
  }

  String _labelOf(Uri u) {
    final c = all().where((c) => c.url == u).firstOrNull;
    return c?.label ?? 'an address not in the list';
  }

  void _setPreferred(Uri? u) {
    _preferred = u;
    _preferredSince = u == null ? null : _clock();
    _primaryTriedAt = null;
    _save();
  }

  void _save() {
    final s = store;
    if (s == null) return;
    final st = EndpointState(
      received: _received,
      preferred: _preferred,
      preferredSince: _preferredSince,
    );
    s.write(st).catchError((Object e) {
      // Не сохранилось — после перезапуска перебор начнётся с прежнего состояния; причина — в журнале.
      _log('${kind.name} address state is not saved: $e', warn: true);
    });
  }
}
