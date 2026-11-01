import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:tayra_api/tayra_api.dart';

import '../log.dart';
import '../platform/platform.dart';
import '../vpn/vpn_api.g.dart';

/// «Проверка подключения» (план #91, решение Д10; VPN-system docs/19, «Проверка подключения»; docs/07, «Проверка
/// подключения»): по кнопке и только при поднятом VPN — какой адрес видят сайты, нет ли утечки IPv6 и DNS, скорость
/// через текущий вариант подключения. Всё идёт так же, как у любого приложения телефона: пакет Tayra всегда в TUN, а
/// запросы к панели — без запасного пути мимо VPN (`tunnelOnly`), иначе ответ мимо туннеля показал бы ложную утечку.
///
/// Адрес ноды не показывается и в журнал не пишется; свой адрес пользователь видит (это его данные), но и он в журнал
/// не идёт: строка итога — только выводы.

/// Внешние адреса проверки. Cloudflare: не наш сервер, без ключа и регистрации, ответ `/cdn-cgi/trace` — строки
/// `ip=`, `loc=` (формат не меняется много лет), площадки по всему миру. IPv4 и IPv6 — по IP (без DNS и правил
/// маршрутизации по имени), третий — на имени сервера замера скорости: так видно, через VPN ли идёт сам замер.
class CheckEndpoints {
  const CheckEndpoints({
    this.trace4 = 'https://1.1.1.1/cdn-cgi/trace',
    this.trace6 = 'https://[2606:4700:4700::1111]/cdn-cgi/trace',
    this.speedTrace = 'https://speed.cloudflare.com/cdn-cgi/trace',
    this.speedDown = 'https://speed.cloudflare.com/__down?bytes={bytes}',
    this.speedUp = 'https://speed.cloudflare.com/__up',
    this.vpnResolver = '1.1.1.1',
  });

  final String trace4;
  final String trace6;
  final String speedTrace;
  final String speedDown;
  final String speedUp;

  /// Резолвер VPN — тот же, что у службы (`TayraVpnService.DNS_RESOLVER`, `https://1.1.1.1/dns-query`): с его сетью
  /// панель сравнивает резолверы, спросившие имя проверки (`expect`).
  final String vpnResolver;
}

/// Пределы замера скорости (значения по умолчанию — явные, пишутся в журнал при каждом замере; docs/07). Замер
/// направления кончается по первому из пределов: время или объём.
class SpeedLimits {
  const SpeedLimits({
    this.seconds = 8,
    this.downBytes = 25 * 1000 * 1000,
    this.upBytes = 10 * 1000 * 1000,
    this.pings = 5,
  });

  /// Сколько длится замер одного направления.
  final int seconds;

  /// Самая большая загрузка и выгрузка, байт (25 МБ и 10 МБ: на 30 Мбит/с — около 8 секунд в каждую сторону).
  final int downBytes;
  final int upBytes;

  /// Сколько маленьких запросов для задержки (медиана; первый — с установкой соединения — не в счёт).
  final int pings;

  int get downMb => downBytes ~/ 1000000;
  int get upMb => upBytes ~/ 1000000;
}

/// Проверка локальной сети (пункт «Локальная сеть»; значения по умолчанию — явные, пишутся в журнал при каждой
/// проверке; docs/07): порты шлюза Wi-Fi по очереди и срок на порт — и на подключение, и на первый байт ответа.
class LanLimits {
  const LanLimits({
    this.ports = const [80, 443],
    this.timeout = const Duration(seconds: 2),
  });

  /// 80 и 443 — веб-интерфейс роутера: у большинства роутеров открыт хотя бы один из них.
  final List<int> ports;
  final Duration timeout;
}

/// Итог пункта.
enum CheckStatus { ok, warning, leak, failed }

/// Какой адрес видят сайты.
enum IpOutcome {
  /// Адрес ноды (панель и Cloudflare видят одну ноду).
  node,

  /// Адрес не наш — утечка.
  leak,

  /// Адрес не наш, но так задумано: «через VPN только выбранные сайты» (routing final = direct).
  selectedOnly,

  /// Cloudflare ответил, панель — нет: чей адрес, не проверено.
  unverified,

  /// Не ответил никто.
  failed,
}

enum Ipv6Outcome { node, blocked, notWorking, leak }

enum DnsOutcome {
  /// Все резолверы — сети резолвера VPN.
  vpnResolver,

  /// Резолвер — адрес нашей ноды (или через неё), сеть не определена.
  viaNode,

  /// Есть резолвер другой сети.
  foreign,

  /// Резолвер спросил, но сеть его неизвестна (на панели нет базы ASN).
  unverified,

  /// Вопрос не дошёл до сервера проверки.
  noAnswer,

  /// Телефон не разрешил имя.
  lookupFailed,

  /// Сервер проверки DNS не настроен (`dns_check_off`) — проверено только по настройкам.
  configOnly,

  /// Панель не ответила (код — в [DnsResult.errorCode]).
  failed,
}

class IpResult {
  IpResult({
    required this.status,
    required this.outcome,
    this.node,
    this.userIp,
    this.country,
    this.independentFailed = false,
  });

  final CheckStatus status;
  final IpOutcome outcome;
  final CheckNodePlace? node;

  /// Адрес пользователя (утечка или «только выбранные сайты»): показывается ему, в журнал не пишется.
  final String? userIp;
  final String? country;

  /// Cloudflare не ответил — итог только по панели.
  final bool independentFailed;
}

class Ipv6Result {
  Ipv6Result({required this.status, required this.outcome, this.userIp});

  final CheckStatus status;
  final Ipv6Outcome outcome;
  final String? userIp;
}

class DnsResult {
  DnsResult({
    required this.status,
    required this.outcome,
    this.operator,
    this.privateDnsHost,
    this.errorCode,
    this.errorMessage,
  });

  final CheckStatus status;
  final DnsOutcome outcome;

  /// Сеть резолвера (VPN или чужого) по базе ASN панели.
  final String? operator;

  /// Включён «Частный DNS» в режиме «Имя хоста» — его сервер.
  final String? privateDnsHost;
  final String? errorCode;
  final String? errorMessage;
}

enum LanOutcome {
  /// Шлюз не ответил, «Доступ к локальной сети без VPN» выключен (или неизвестен): как и задумано.
  closed,

  /// Шлюз ответил, доступ включён (или неизвестен).
  open,

  /// Шлюз ответил, хотя доступ выключен: локальная сеть видна приложениям в VPN — ошибка.
  openError,

  /// Доступ включён, но шлюз не ответил ни на одном порту: доступ не подтверждён (у роутера порты закрыты).
  noAnswer,

  /// Нет сети Wi-Fi или Ethernet под VPN — локальной сети нет.
  noLan,

  /// У сети нет шлюза с частным адресом IPv4.
  noGateway,

  /// Android не ответил (код — в [LanResult.errorCode]).
  failed,
}

class LanResult {
  LanResult({
    required this.status,
    required this.outcome,
    required this.ports,
    required this.appsMode,
    this.lanBypass,
    this.throughTayra = false,
    this.excludedApps,
    this.errorCode,
    this.hiddenInAll = false,
  });

  final CheckStatus status;
  final LanOutcome outcome;

  /// Проверенные порты (текст «не ответил на портах …»).
  final List<int> ports;

  /// Режим приложений ленты (`all`, `bypass`, `only`); null — ленты нет.
  final String? appsMode;

  /// `settings.lan_bypass` ленты; null — ленты нет или поля нет.
  final bool? lanBypass;

  /// Лента знает «напрямую через Tayra» (`routing.apps.hidden` есть, панель с 28.10.2026): приложения мимо VPN в TUN,
  /// и выключенный доступ закрывает локальную сеть и им. false — панель старше (или ленты нет): все приложения мимо VPN
  /// исключает система.
  final bool throughTayra;

  /// Сколько приложений исключила система — они видят локальную сеть всегда ([_excludedApps]): при [throughTayra] —
  /// «Скрыть VPN от приложения», иначе все мимо VPN. null — система никого не исключает ([systemExcludes]) или число
  /// неизвестно.
  final int? excludedApps;
  final String? errorCode;

  /// Включён «Только выбранные приложения через VPN» или «Выбранные приложения мимо VPN».
  bool get appsModeOn => appsMode == 'bypass' || appsMode == 'only';

  /// Система может исключать приложения: включён режим приложений ([appsModeOn]) или при «все через VPN» есть скрытые
  /// («Скрыть VPN от приложений», `routing.apps.hidden` при `all`) — тогда [excludedApps] посчитан.
  bool get systemExcludes => appsModeOn || (appsMode == 'all' && hiddenInAll);

  /// При «все через VPN» в ленте есть скрытые приложения.
  final bool hiddenInAll;
}

class SpeedResult {
  SpeedResult({
    required this.status,
    this.downMbps,
    this.upMbps,
    this.latencyMs,
    required this.viaVpn,
  });

  final CheckStatus status;
  final double? downMbps;
  final double? upMbps;
  final int? latencyMs;

  /// Сервер замера видел ноду. false — замер шёл мимо VPN (или это не проверено).
  final bool viaVpn;
}

class ConnectionReport {
  ConnectionReport({
    required this.ip,
    required this.ipv6,
    required this.dns,
    required this.speed,
    required this.lan,
    required this.variant,
  });

  final IpResult ip;
  final Ipv6Result ipv6;
  final DnsResult dns;
  final SpeedResult speed;
  final LanResult lan;

  /// Вариант подключения, через который шла проверка.
  final VpnVariant? variant;
}

/// Ответ `/cdn-cgi/trace`: адрес и страна.
class TraceAnswer {
  TraceAnswer(this.ip, this.loc);

  final String ip;
  final String? loc;

  /// Строки `ключ=значение`; без `ip=` — FormatException.
  static TraceAnswer parse(String body) {
    String? ip;
    String? loc;
    for (final line in body.split('\n')) {
      final i = line.indexOf('=');
      if (i < 0) continue;
      final k = line.substring(0, i).trim();
      final v = line.substring(i + 1).trim();
      if (k == 'ip') ip = v;
      if (k == 'loc') loc = v;
    }
    if (ip == null || InternetAddress.tryParse(ip) == null) {
      throw const FormatException('trace: no ip= line');
    }
    return TraceAnswer(ip, loc);
  }
}

typedef Lookup = Future<List<InternetAddress>> Function(String host);

/// Проверка подключения. [external] — клиент для Cloudflare (в приложении — обычный, через TUN; в тестах — заглушка).
class ConnectionChecker {
  ConnectionChecker({
    required this.api,
    required this.external,
    required this.privateDns,
    required this.lanProbe,
    required this.installedApps,
    required this.log,
    Lookup? lookup,
    this.endpoints = const CheckEndpoints(),
    this.limits = const SpeedLimits(),
    this.lanLimits = const LanLimits(),
    this.timeout = const Duration(seconds: 10),
    this.dnsWait = const Duration(seconds: 1),
    this.dnsPolls = 3,
  }) : lookup = lookup ?? InternetAddress.lookup;

  final TayraApi api;
  final http.Client external;
  final Future<PrivateDnsStatus> Function() privateDns;

  /// Подключение к шлюзу Wi-Fi обычным сокетом (PlatformBridge.lanProbe): так, как его открыло бы приложение в VPN.
  final Future<LanProbe> Function(List<int> ports, int timeoutMs) lanProbe;

  /// Установленные приложения — для числа приложений мимо VPN при режиме приложений.
  final Future<InstalledApps> Function() installedApps;
  final AppLog log;
  final Lookup lookup;
  final CheckEndpoints endpoints;
  final SpeedLimits limits;
  final LanLimits lanLimits;

  /// Срок одного запроса проверки (кроме замера скорости — у него [SpeedLimits.seconds]).
  final Duration timeout;

  /// Пауза между чтениями резолверов и сколько раз читать, пока вопрос не дошёл.
  final Duration dnsWait;
  final int dnsPolls;

  /// Вся проверка. [feed] и [status] — лента и состояние службы: по ним — несёт ли текущий вариант IPv6 и не идут ли
  /// через VPN только выбранные сайты. VPN не поднят — вызывающий проверку не запускает (экран объясняет почему).
  Future<ConnectionReport> run({
    required VpnStatus status,
    required NativeConfig? feed,
  }) async {
    final variant = _current(status);
    final ipv6Expected = _ipv6Expected(feed, variant);
    final selectedOnly = feed?.settings?.routing.finalOutbound == 'direct';
    log.info(
      'connection check: started (ipv6 expected: $ipv6Expected, selected sites only: $selectedOnly; '
      'speed limits ${limits.seconds} s or ${limits.downMb} MB down and ${limits.upMb} MB up, ${limits.pings} pings; '
      'lan gateway ports ${lanLimits.ports.join(', ')}, ${lanLimits.timeout.inMilliseconds} ms each)',
    );
    // Локальная сеть — параллельно остальным пунктам: её ожидание (до двух сроков на порт) не удлиняет проверку.
    // Обработчик ошибки — сразу: иначе сбой до `await` ниже ушёл бы в зону необработанным.
    final lanCheck = _lan(feed).then(
      (r) => r,
      onError: (Object e, StackTrace st) {
        log.error('connection check: lan check failed', e, st);
        return LanResult(
          status: CheckStatus.failed,
          outcome: LanOutcome.failed,
          ports: lanLimits.ports,
          appsMode: feed?.settings?.routing.appsMode,
          errorCode: 'lan_check_unavailable',
        );
      },
    );
    final traces = await Future.wait([
      _trace('ipv4', endpoints.trace4),
      _trace('ipv6', endpoints.trace6),
      _trace('speed host', endpoints.speedTrace),
    ]);
    final t4 = traces[0], t6 = traces[1], ts = traces[2];
    final seen = [t4?.ip, t6?.ip, ts?.ip].whereType<String>().toList();
    CheckIpResult? panel;
    String? panelError;
    try {
      panel = await api.checkIp(seen);
    } on ApiException catch (e) {
      panelError = e.code;
      log.warn('connection check: the panel address check failed (${e.code})');
    }
    bool same(String? ip) =>
        ip != null &&
        (panel?.seen.any((s) => s.ip == _canon(ip) && s.sameNode) ?? false);
    final ip = _ipVerdict(panel, t4, same(t4?.ip), selectedOnly);
    final ipv6 = _ipv6Verdict(panel, t6, same(t6?.ip), ipv6Expected);
    final dns = await _dns();
    final speed = await _speed(viaVpn: panel?.node != null && same(ts?.ip));
    final lan = await lanCheck;
    log.info(
      'connection check: ip=${ip.outcome.name}${ip.independentFailed ? ' (cloudflare did not answer)' : ''}'
      '${panelError == null ? '' : ' panel=$panelError'} ipv6=${ipv6.outcome.name} '
      'dns=${dns.outcome.name}${dns.privateDnsHost != null ? ' private_dns=strict' : ''}'
      '${dns.errorCode == null ? '' : ' (${dns.errorCode})'} '
      'speed=${speed.status.name} down=${_mbps(speed.downMbps)} up=${_mbps(speed.upMbps)} '
      'latency=${speed.latencyMs ?? '-'}ms via_vpn=${speed.viaVpn} lan=${lan.outcome.name}',
    );
    return ConnectionReport(
      ip: ip,
      ipv6: ipv6,
      dns: dns,
      speed: speed,
      lan: lan,
      variant: variant,
    );
  }

  static String _mbps(double? v) => v == null ? '-' : v.toStringAsFixed(1);

  static String _canon(String ip) =>
      InternetAddress.tryParse(ip)?.address ?? ip;

  static VpnVariant? _current(VpnStatus s) {
    for (final v in s.variants) {
      if (v.key == s.current) return v;
    }
    return null;
  }

  /// Несёт ли текущий вариант IPv6 — как решает ядро (core/tunnel: нода выпускает по IPv6, у пира он включён).
  static bool _ipv6Expected(NativeConfig? feed, VpnVariant? v) {
    if (feed == null || v == null) return false;
    for (final n in feed.nodes) {
      if (n.name != v.node) continue;
      if (!n.exitIpv6) return false;
      for (final e in n.endpoints) {
        if ('${n.name}/${e.endpoint.id}' == v.key) return e.peer?.ipv6 ?? true;
      }
    }
    return false;
  }

  /// GET `/cdn-cgi/trace`; не ответил — null и строка в журнале (без адреса).
  Future<TraceAnswer?> _trace(String what, String url) async {
    try {
      final res = await external.get(Uri.parse(url)).timeout(timeout);
      if (res.statusCode != 200) {
        log.info(
          'connection check: cloudflare trace ($what) answered HTTP ${res.statusCode}',
        );
        return null;
      }
      return TraceAnswer.parse(res.body);
    } on Object catch (e) {
      // Для IPv6 без IPv6 в туннеле отказ — ожидаемый итог (ядро отклоняет такие соединения).
      log.info(
        'connection check: cloudflare trace ($what) did not answer (${e.runtimeType})',
      );
      return null;
    }
  }

  IpResult _ipVerdict(
    CheckIpResult? panel,
    TraceAnswer? t4,
    bool t4Same,
    bool selectedOnly,
  ) {
    if (panel == null) {
      if (t4 == null) {
        return IpResult(status: CheckStatus.failed, outcome: IpOutcome.failed);
      }
      return IpResult(
        status: CheckStatus.warning,
        outcome: IpOutcome.unverified,
        userIp: t4.ip,
      );
    }
    final viaNode = panel.node != null && (t4 == null || t4Same);
    if (viaNode) {
      return IpResult(
        status: t4 == null ? CheckStatus.warning : CheckStatus.ok,
        outcome: IpOutcome.node,
        node: panel.node,
        independentFailed: t4 == null,
      );
    }
    // Чей-то не наш адрес: панели (если она сама не через ноду) или Cloudflare (если панель видит ноду, а он — нет).
    final userIp = panel.node == null ? panel.ip : t4!.ip;
    final country = panel.node == null ? panel.country : t4!.loc;
    if (selectedOnly) {
      return IpResult(
        status: CheckStatus.ok,
        outcome: IpOutcome.selectedOnly,
        userIp: userIp,
        country: country,
      );
    }
    return IpResult(
      status: CheckStatus.leak,
      outcome: IpOutcome.leak,
      userIp: userIp,
      country: country,
      independentFailed: t4 == null,
    );
  }

  Ipv6Result _ipv6Verdict(
    CheckIpResult? panel,
    TraceAnswer? t6,
    bool same,
    bool expected,
  ) {
    if (t6 == null) {
      // Запрос на адрес только IPv6 не прошёл: мимо туннеля IPv6 не ушёл. Ждали IPv6 — он не работает (не утечка).
      return expected
          ? Ipv6Result(
              status: CheckStatus.warning,
              outcome: Ipv6Outcome.notWorking,
            )
          : Ipv6Result(status: CheckStatus.ok, outcome: Ipv6Outcome.blocked);
    }
    if (same) {
      return Ipv6Result(status: CheckStatus.ok, outcome: Ipv6Outcome.node);
    }
    if (panel == null) {
      // Ответ с IPv6 пришёл, но сверить его с нодой нечем: при туннеле без IPv6 ответа быть не должно.
      return expected
          ? Ipv6Result(
              status: CheckStatus.warning,
              outcome: Ipv6Outcome.notWorking,
            )
          : Ipv6Result(
              status: CheckStatus.leak,
              outcome: Ipv6Outcome.leak,
              userIp: t6.ip,
            );
    }
    return Ipv6Result(
      status: CheckStatus.leak,
      outcome: Ipv6Outcome.leak,
      userIp: t6.ip,
    );
  }

  Future<DnsResult> _dns() async {
    String? strictHost;
    try {
      final p = await privateDns();
      log.info('connection check: private dns mode ${p.mode}');
      if (p.mode == 'strict') strictHost = p.serverName ?? '';
    } on PlatformCommandError catch (e) {
      log.warn('connection check: private dns state unknown (${e.code})');
    }
    DnsProbe probe;
    try {
      probe = await api.startDnsCheck();
    } on ApiException catch (e) {
      if (e.code == 'dns_check_off') {
        log.info(
          'connection check: the panel has no dns check zone: checked by the phone settings only',
        );
        return DnsResult(
          status: strictHost != null ? CheckStatus.warning : CheckStatus.ok,
          outcome: DnsOutcome.configOnly,
          privateDnsHost: strictHost,
        );
      }
      return DnsResult(
        status: CheckStatus.failed,
        outcome: DnsOutcome.failed,
        privateDnsHost: strictHost,
        errorCode: e.code,
        errorMessage: e.message,
      );
    }
    try {
      await lookup(probe.name).timeout(timeout);
    } on Object catch (e) {
      log.warn(
        'connection check: the test name did not resolve (${e.runtimeType})',
      );
      return DnsResult(
        status: CheckStatus.failed,
        outcome: DnsOutcome.lookupFailed,
        privateDnsHost: strictHost,
        errorCode: 'check_dns_lookup_failed',
      );
    }
    var resolvers = const <DnsResolverInfo>[];
    for (var i = 0; i < dnsPolls && resolvers.isEmpty; i++) {
      if (i > 0) await Future<void>.delayed(dnsWait);
      try {
        resolvers = await api.dnsCheck(
          probe.token,
          expect: endpoints.vpnResolver,
        );
      } on ApiException catch (e) {
        return DnsResult(
          status: CheckStatus.failed,
          outcome: DnsOutcome.failed,
          privateDnsHost: strictHost,
          errorCode: e.code,
          errorMessage: e.message,
        );
      }
    }
    if (resolvers.isEmpty) {
      return DnsResult(
        status: CheckStatus.failed,
        outcome: DnsOutcome.noAnswer,
        privateDnsHost: strictHost,
        errorCode: 'check_dns_no_answer',
      );
    }
    log.info(
      'connection check: ${resolvers.length} resolver(s): '
      '${resolvers.map((r) => r.viaNode ? 'node' : (r.expected == null ? 'unknown' : (r.expected! ? 'vpn' : 'AS${r.asn}'))).join(', ')}',
    );
    final foreign = resolvers.where((r) => !r.viaNode && r.expected == false);
    if (foreign.isNotEmpty) {
      return DnsResult(
        status: CheckStatus.leak,
        outcome: DnsOutcome.foreign,
        operator: foreign.first.operator,
        privateDnsHost: strictHost,
      );
    }
    final unknown = resolvers.where((r) => !r.viaNode && r.expected == null);
    if (unknown.isNotEmpty) {
      return DnsResult(
        status: CheckStatus.warning,
        outcome: DnsOutcome.unverified,
        privateDnsHost: strictHost,
      );
    }
    final vpn = resolvers.where((r) => r.expected == true);
    return DnsResult(
      // Строгий «Частный DNS» того же оператора (например, Cloudflare) сеть не отличит, но имена разрешает он.
      status: strictHost != null ? CheckStatus.warning : CheckStatus.ok,
      outcome: vpn.isEmpty ? DnsOutcome.viaNode : DnsOutcome.vpnResolver,
      operator: vpn.isEmpty ? null : vpn.first.operator,
      privateDnsHost: strictHost,
    );
  }

  /// Локальная сеть: шлюз Wi-Fi через VPN ([lanProbe]) и что должно быть по настройке `lan_bypass` ленты. Адрес шлюза
  /// сюда не приходит; в журнал — исход, сеть и итог по портам.
  Future<LanResult> _lan(NativeConfig? feed) async {
    final settings = feed?.settings;
    final lanBypass = settings?.lanBypass;
    final routing = settings?.routing;
    final appsMode = routing?.appsMode;
    final throughTayra = routing?.hiddenApps != null;
    final hiddenInAll =
        appsMode == 'all' && (routing?.hiddenApps?.isNotEmpty ?? false);
    final ports = lanLimits.ports;
    final excluded =
        routing != null &&
            (appsMode == 'bypass' || appsMode == 'only' || hiddenInAll)
        ? await _excludedApps(routing)
        : null;
    LanResult result(CheckStatus s, LanOutcome o, {String? code}) => LanResult(
      status: s,
      outcome: o,
      ports: ports,
      appsMode: appsMode,
      lanBypass: lanBypass,
      throughTayra: throughTayra,
      excludedApps: excluded,
      errorCode: code,
      hiddenInAll: hiddenInAll,
    );
    final LanProbe probe;
    try {
      probe = await lanProbe(ports, lanLimits.timeout.inMilliseconds);
    } on PlatformCommandError catch (e) {
      log.warn('connection check: lan probe failed (${e.code})');
      return result(CheckStatus.failed, LanOutcome.failed, code: e.code);
    }
    final r = switch (probe.outcome) {
      'answered' when lanBypass == false => result(
        CheckStatus.leak,
        LanOutcome.openError,
      ),
      'answered' => result(CheckStatus.ok, LanOutcome.open),
      'no_answer' when lanBypass == true => result(
        CheckStatus.warning,
        LanOutcome.noAnswer,
      ),
      'no_answer' => result(CheckStatus.ok, LanOutcome.closed),
      'no_lan' => result(CheckStatus.failed, LanOutcome.noLan),
      'no_gateway' => result(CheckStatus.failed, LanOutcome.noGateway),
      // Kotlin и Dart — одна сборка; незнакомый исход — ошибка программы: «не проверено» с кодом и строкой в журнале.
      _ => result(
        CheckStatus.failed,
        LanOutcome.failed,
        code: 'lan_check_unavailable',
      ),
    };
    log.info(
      'connection check: lan=${r.outcome.name} probe=${probe.outcome} network=${probe.network} '
      'ports=[${probe.ports.join(', ')}] lan_bypass=${lanBypass ?? 'unknown (no feed settings)'} '
      'apps_mode=${appsMode ?? 'unknown'}'
      '${r.systemExcludes ? ' ${throughTayra ? 'hidden by the system' : 'outside the vpn (panel without hidden)'}: ${excluded == null ? 'unknown' : '$excluded app(s)'}' : ''}',
    );
    return r;
  }

  /// Сколько приложений исключила система (вне TUN — локальную сеть они видят всегда) — как считает ядро (`appsRoute`,
  /// core/tunnel/plan.go) и служба (строка `lan:` журнала). Лента с `hidden`: bypass — скрытые из списка «мимо VPN»,
  /// only — скрытые не из списка «через VPN», all — все скрытые (остальные в VPN); остальные приложения мимо VPN —
  /// «напрямую через Tayra», в TUN. Лента без
  /// `hidden` (панель старше 28.10.2026): bypass — весь список «мимо VPN», only — все не из списка. «Без интернета» и сам
  /// Tayra всегда в TUN (Tayra в [InstalledApps.apps] не входит); не установленные не в счёт. Список не прочитан — null.
  Future<int?> _excludedApps(AppRouting routing) async {
    final InstalledApps apps;
    try {
      apps = await installedApps();
    } on PlatformCommandError catch (e) {
      log.warn(
        'connection check: installed apps are not readable (${e.code}): the number of apps hidden from the vpn by '
        'the system is unknown',
      );
      return null;
    }
    final installed = {for (final a in apps.apps) a.packageName};
    final listed = routing.apps.toSet();
    // null — панель старше 26.10.2026, «Без интернета» нет (служба пишет `apps_block_missing` в журнал): исключать нечего.
    final blocked = routing.blockedApps?.toSet() ?? const <String>{};
    bool counts(String p) =>
        p != apps.ownPackage && !blocked.contains(p) && installed.contains(p);
    final hidden = routing.hiddenApps?.toSet();
    if (hidden != null) {
      return switch (routing.appsMode) {
        'bypass' => hidden.where((p) => listed.contains(p) && counts(p)).length,
        'only' => hidden.where((p) => !listed.contains(p) && counts(p)).length,
        'all' => hidden.where(counts).length,
        _ => 0,
      };
    }
    return switch (routing.appsMode) {
      'bypass' => listed.where(counts).length,
      _ => installed.where((p) => !listed.contains(p) && counts(p)).length,
    };
  }

  Future<SpeedResult> _speed({required bool viaVpn}) async {
    final latency = await _latency();
    final down = await _download();
    final up = await _upload();
    final measured = down != null || up != null;
    return SpeedResult(
      status: !measured
          ? CheckStatus.failed
          : (viaVpn ? CheckStatus.ok : CheckStatus.warning),
      downMbps: down,
      upMbps: up,
      latencyMs: latency,
      viaVpn: viaVpn,
    );
  }

  Uri _downUrl(int bytes) =>
      Uri.parse(endpoints.speedDown.replaceAll('{bytes}', '$bytes'));

  /// Медиана [SpeedLimits.pings] запросов `__down?bytes=0`; первый (с установкой соединения) не в счёт.
  Future<int?> _latency() async {
    final ms = <int>[];
    for (var i = 0; i <= limits.pings; i++) {
      final sw = Stopwatch()..start();
      try {
        final res = await external.get(_downUrl(0)).timeout(timeout);
        if (res.statusCode != 200) {
          log.info(
            'connection check: latency request answered HTTP ${res.statusCode}',
          );
          return null;
        }
      } on Object catch (e) {
        log.info('connection check: latency request failed (${e.runtimeType})');
        return null;
      }
      if (i > 0) ms.add(sw.elapsedMilliseconds);
    }
    ms.sort();
    return ms[ms.length ~/ 2];
  }

  /// Загрузка: один запрос на [SpeedLimits.downBytes], чтение до конца или до [SpeedLimits.seconds]; скорость — байты
  /// за время от первого байта.
  Future<double?> _download() async {
    final limit = Duration(seconds: limits.seconds);
    StreamSubscription<List<int>>? sub;
    try {
      final res = await external
          .send(http.Request('GET', _downUrl(limits.downBytes)))
          .timeout(timeout);
      if (res.statusCode != 200) {
        log.info('connection check: download answered HTTP ${res.statusCode}');
        return null;
      }
      var bytes = 0;
      Stopwatch? sw;
      final done = Completer<void>();
      sub = res.stream.listen(
        (chunk) {
          sw ??= Stopwatch()..start();
          bytes += chunk.length;
          if (sw!.elapsed >= limit && !done.isCompleted) done.complete();
        },
        onError: (Object e) {
          if (!done.isCompleted) done.completeError(e);
        },
        onDone: () {
          if (!done.isCompleted) done.complete();
        },
        cancelOnError: true,
      );
      await done.future.timeout(limit + timeout);
      final secs = (sw?.elapsedMicroseconds ?? 0) / 1e6;
      log.info(
        'connection check: downloaded ${bytes ~/ 1000} KB in ${secs.toStringAsFixed(1)} s',
      );
      if (bytes == 0 || secs <= 0) return null;
      return bytes * 8 / secs / 1e6;
    } on Object catch (e) {
      log.info('connection check: download failed (${e.runtimeType})');
      return null;
    } finally {
      // Отписка закрывает соединение: остаток не качается (предел трафика).
      unawaited(sub?.cancel());
    }
  }

  /// Выгрузка: запросы по 1, 2, 3 и 4 МБ (в сумме [SpeedLimits.upBytes]) подряд, пока не кончится время; скорость —
  /// байты за время запросов (оценка снизу: время ответа сервера — в счёте).
  Future<double?> _upload() async {
    final limit = Duration(seconds: limits.seconds);
    final total = Stopwatch()..start();
    var bytes = 0;
    var piece = 1000 * 1000;
    try {
      while (bytes < limits.upBytes && total.elapsed < limit) {
        final size = piece.clamp(1, limits.upBytes - bytes);
        final res = await external
            .post(
              Uri.parse(endpoints.speedUp),
              headers: {'Content-Type': 'application/octet-stream'},
              body: Uint8List(size),
            )
            .timeout(limit + timeout);
        if (res.statusCode != 200) {
          log.info('connection check: upload answered HTTP ${res.statusCode}');
          break;
        }
        bytes += size;
        piece += 1000 * 1000;
      }
    } on Object catch (e) {
      log.info('connection check: upload failed (${e.runtimeType})');
    }
    final secs = total.elapsedMicroseconds / 1e6;
    log.info(
      'connection check: uploaded ${bytes ~/ 1000} KB in ${secs.toStringAsFixed(1)} s',
    );
    if (bytes == 0 || secs <= 0) return null;
    return bytes * 8 / secs / 1e6;
  }
}
