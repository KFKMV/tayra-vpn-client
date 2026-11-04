import 'dart:async';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../check/connection_check.dart';
import '../errors/error_text.dart';
import '../theme/tayra_theme.dart';
import '../vpn/vpn_api.g.dart';
import '../widgets/common.dart';

/// «Проверка подключения» (план #91, Д10; docs/07, «Проверка подключения»): одна кнопка — какой адрес видят сайты,
/// утечки IPv6 и DNS, скорость через текущий вариант, закрыта ли локальная сеть для приложений в VPN. Запускается только по кнопке и только при поднятом VPN (иначе —
/// объяснение, почему нет). Адрес ноды не показывается; свой адрес пользователь видит, в журнал он не пишется.
class ConnectionCheckScreen extends StatefulWidget {
  const ConnectionCheckScreen({
    super.key,
    required this.services,
    this.checker,
  });

  final AppServices services;

  /// Проверка; null — настоящая (Cloudflare через TUN обычным клиентом HTTP). Тесты дают свою.
  final ConnectionChecker? checker;

  @override
  State<ConnectionCheckScreen> createState() => _ConnectionCheckScreenState();
}

class _ConnectionCheckScreenState extends State<ConnectionCheckScreen> {
  late final ConnectionChecker _checker;
  http.Client? _own;
  ConnectionReport? _report;
  bool _running = false;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    final given = widget.checker;
    if (given != null) {
      _checker = given;
    } else {
      final client = _own = http.Client();
      _checker = ConnectionChecker(
        api: s.api,
        external: client,
        privateDns: s.platform.privateDns,
        lanProbe: s.platform.lanProbe,
        installedApps: s.platform.installedApps,
        log: s.log,
      );
    }
    s.vpn.addListener(_onVpn);
  }

  @override
  void dispose() {
    s.vpn.removeListener(_onVpn);
    _own?.close();
    super.dispose();
  }

  void _onVpn() {
    if (mounted) setState(() {});
  }

  bool get _connected => s.vpn.value.state == VpnStateKind.connected;

  Future<void> _run() async {
    if (!_connected) {
      s.log.info(
        'connection check: not started: the vpn is ${s.vpn.value.state.name}',
      );
      return;
    }
    setState(() => _running = true);
    try {
      final r = await _checker.run(status: s.vpn.value, feed: s.account.feed);
      if (mounted) setState(() => _report = r);
    } on Object catch (e, st) {
      // Каждый пункт свои отказы разбирает сам; сюда доходит только ошибка программы — в журнал с местом.
      s.log.error('connection check failed', e, st);
    } finally {
      if (mounted) setState(() => _running = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final r = _report;
    final limits = _checker.limits;
    return Scaffold(
      appBar: AppBar(title: Text(l.checkTitle)),
      body: ListView(
        padding: screenPadding(
          context,
          const EdgeInsets.symmetric(vertical: 8),
        ),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Text(l.checkIntro(limits.downMb, limits.upMb)),
          ),
          if (!_connected)
            ListTile(
              key: const Key('check-vpn-off'),
              leading: const Icon(Icons.vpn_lock_outlined),
              title: Text(l.checkVpnOff),
            ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: FilledButton(
              key: const Key('check-run'),
              onPressed: _running || !_connected ? null : _run,
              child: Text(r == null ? l.checkRun : l.checkRetry),
            ),
          ),
          if (_running)
            ListTile(
              key: const Key('check-running'),
              leading: const SizedBox(
                width: 24,
                height: 24,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
              title: Text(l.checkRunning),
            ),
          if (r != null && !_running) ..._results(context, l, r),
        ],
      ),
    );
  }

  List<Widget> _results(
    BuildContext context,
    AppLocalizations l,
    ConnectionReport r,
  ) {
    final a = s.account;
    final lang = l.localeName;
    final v = r.variant;
    final country = a.countryName;
    String code(String text, String? c) =>
        c == null ? text : l.errorWithCode(text, c);

    // Какой адрес видят сайты.
    final ip = r.ip;
    final ipLines = <String>[];
    var ipAdvice = <String>[];
    switch (ip.outcome) {
      case IpOutcome.node:
        final n = ip.node!;
        final city = n.cityFor(lang);
        ipLines.add(l.checkIpNode(city.isEmpty ? country(n.country) : city));
        if (ip.independentFailed) ipLines.add(l.checkIpIndependentFailed);
      case IpOutcome.leak:
        ipLines.add(l.checkIpLeak(ip.userIp!));
        if (ip.country case final c?) ipLines.add(l.checkIpCountry(country(c)));
        ipAdvice = [l.checkIpLeakAdvice];
      case IpOutcome.selectedOnly:
        ipLines.add(l.checkIpSelectedOnly(ip.userIp!));
        if (ip.country case final c?) ipLines.add(l.checkIpCountry(country(c)));
      case IpOutcome.unverified:
        ipLines.add(l.checkIpUnverified(ip.userIp!));
      case IpOutcome.failed:
        ipLines.add(l.checkIpFailed);
    }

    final v6 = r.ipv6;
    final v6Lines = [
      switch (v6.outcome) {
        Ipv6Outcome.node => l.checkIpv6Node,
        Ipv6Outcome.blocked => l.checkIpv6Blocked,
        Ipv6Outcome.notWorking => l.checkIpv6NotWorking,
        Ipv6Outcome.leak => l.checkIpv6Leak(v6.userIp!),
      },
    ];

    final d = r.dns;
    final dnsLines = <String>[];
    final dnsAdvice = <String>[];
    switch (d.outcome) {
      case DnsOutcome.vpnResolver:
        dnsLines.add(
          d.operator == null ? l.checkDnsVpnNode : l.checkDnsVpn(d.operator!),
        );
      case DnsOutcome.viaNode:
        dnsLines.add(l.checkDnsVpnNode);
      case DnsOutcome.foreign:
        dnsLines.add(
          d.operator == null
              ? l.checkDnsForeignUnknown
              : l.checkDnsForeign(d.operator!),
        );
        if (d.privateDnsHost == null) dnsAdvice.add(l.checkDnsAdvice);
      case DnsOutcome.unverified:
        dnsLines.add(l.checkDnsUnverified);
      case DnsOutcome.noAnswer:
        dnsLines.add(code(l.checkDnsNoAnswer, d.errorCode));
      case DnsOutcome.lookupFailed:
        dnsLines.add(code(l.checkDnsLookupFailed, d.errorCode));
        if (d.privateDnsHost == null) dnsAdvice.add(l.checkDnsAdvice);
      case DnsOutcome.configOnly:
        if (d.privateDnsHost == null) dnsLines.add(l.checkDnsConfigOnly);
      case DnsOutcome.failed:
        dnsLines.add(
          errorText(
            l,
            code: d.errorCode!,
            message: d.errorMessage ?? d.errorCode!,
          ),
        );
    }
    if (d.privateDnsHost != null) {
      dnsLines.add(
        l.checkPrivateDnsStrict(
          d.privateDnsHost!.isEmpty ? '—' : d.privateDnsHost!,
        ),
      );
      dnsAdvice.add(l.checkPrivateDnsAdvice);
    }

    final sp = r.speed;
    String mbps(double? x) =>
        x == null ? l.checkSpeedUnmeasured : x.toStringAsFixed(x < 10 ? 1 : 0);
    final speedLines = <String>[];
    final speedAdvice = <String>[];
    if (sp.status == CheckStatus.failed) {
      speedLines.add(code(l.checkSpeedFailed, 'check_speed_failed'));
    } else {
      speedLines
        ..add(l.checkSpeedDown(mbps(sp.downMbps)))
        ..add(l.checkSpeedUp(mbps(sp.upMbps)))
        ..add(
          l.checkSpeedLatency(
            sp.latencyMs?.toString() ?? l.checkSpeedUnmeasured,
          ),
        );
      speedLines.add(sp.viaVpn ? l.checkSpeedSource : l.checkSpeedNotVpn);
      if (sp.viaVpn) speedAdvice.add(l.checkSpeedAdvice);
    }

    final lan = r.lan;
    final lanLines = [
      switch (lan.outcome) {
        LanOutcome.closed => l.checkLanClosed,
        LanOutcome.open => l.checkLanOpen,
        LanOutcome.openError => l.checkLanOpenError,
        LanOutcome.noAnswer => l.checkLanNoAnswer(lan.ports.join(', ')),
        LanOutcome.noLan => l.checkLanNoLan,
        LanOutcome.noGateway => l.checkLanNoGateway,
        LanOutcome.failed => code(l.checkLanFailed, lan.errorCode),
      },
    ];
    // Кто видит локальную сеть при выключенном «Доступе к локальной сети без VPN» (включён — она открыта всем, пояснять
    // нечего): все приложения в TUN — через VPN и «напрямую через Tayra» — её не видят, видят только исключённые системой
    // («Скрыть VPN от приложения»; у панели без `hidden` — все мимо VPN, прежний текст). Никого вне TUN — «закрыта для всех»;
    // при «все через VPN» со скрытыми приложениями — как в режиме приложений: их видно числом.
    final lanAdvice = <String>[
      if (lan.lanBypass != true)
        if (lan.appsMode == 'all' && !lan.systemExcludes)
          l.checkLanAllClosed
        else if (lan.throughTayra || lan.appsMode == null) ...[
          l.checkLanHiddenNote,
          if (lan.systemExcludes)
            switch (lan.excludedApps) {
              null => l.checkLanHiddenUnknown,
              0 => l.checkLanAllClosed,
              final n => l.checkLanHiddenApps(n),
            },
        ] else ...[
          l.checkLanOutsideNote,
          if (lan.systemExcludes)
            lan.excludedApps == null
                ? l.checkLanOutsideUnknown
                : l.checkLanOutsideApps(lan.excludedApps!),
        ],
    ];

    return [
      if (v != null)
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
          child: Text(
            l.checkVia(a.placeName(v.country, v.city, lang), v.profileLabel),
            key: const Key('check-variant'),
          ),
        ),
      _Item(
        key: const Key('check-ip'),
        title: l.checkIpTitle,
        status: ip.status,
        lines: ipLines,
        advice: ipAdvice,
      ),
      _Item(
        key: const Key('check-ipv6'),
        title: l.checkIpv6Title,
        status: v6.status,
        lines: v6Lines,
        advice: v6.outcome == Ipv6Outcome.leak ? [l.checkIpv6Advice] : const [],
      ),
      _Item(
        key: const Key('check-dns'),
        title: l.checkDnsTitle,
        status: d.status,
        lines: dnsLines,
        advice: dnsAdvice,
      ),
      _Item(
        key: const Key('check-speed'),
        title: l.checkSpeedTitle,
        status: sp.status,
        lines: speedLines,
        advice: speedAdvice,
      ),
      _Item(
        key: const Key('check-lan'),
        title: l.checkLanTitle,
        status: lan.status,
        lines: lanLines,
        advice: lanAdvice,
      ),
    ];
  }
}

/// Пункт проверки: значок и подпись статуса, строки итога, совет.
class _Item extends StatelessWidget {
  const _Item({
    super.key,
    required this.title,
    required this.status,
    required this.lines,
    required this.advice,
  });

  final String title;
  final CheckStatus status;
  final List<String> lines;
  final List<String> advice;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final (icon, color, label) = switch (status) {
      CheckStatus.ok => (
        Icons.check_circle_outline,
        accentText(scheme),
        l.checkStatusOk,
      ),
      CheckStatus.warning => (
        Icons.warning_amber_outlined,
        scheme.tertiary,
        l.checkStatusWarning,
      ),
      CheckStatus.leak => (
        Icons.error_outline,
        scheme.error,
        l.checkStatusLeak,
      ),
      CheckStatus.failed => (
        Icons.help_outline,
        scheme.outline,
        l.checkStatusFailed,
      ),
    };
    return Card(
      margin: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(icon, color: color, semanticLabel: label),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    title,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                ),
                Text(label, style: TextStyle(color: color)),
              ],
            ),
            const SizedBox(height: 6),
            for (final t in lines)
              Padding(padding: const EdgeInsets.only(top: 2), child: Text(t)),
            for (final t in advice)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(t, style: Theme.of(context).textTheme.bodySmall),
              ),
          ],
        ),
      ),
    );
  }
}
