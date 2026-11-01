import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../settings/local_settings.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';

/// Журнал переключений службы :vpn (VPN-system docs/19): когда, с чего на что, причина, результат проверки. Новые —
/// сверху. Без адресов: подпись протокола и место. Тот же журнал уходит в диагностику для поддержки (support_screen).
class SwitchLogScreen extends StatefulWidget {
  const SwitchLogScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<SwitchLogScreen> createState() => _SwitchLogScreenState();
}

class _SwitchLogScreenState extends State<SwitchLogScreen> {
  late final Future<List<VpnSwitch>> _log = widget.services.vpn.switchLog();

  AppServices get s => widget.services;

  String _title(String label, String? country, String? city, String lang) {
    if (country == null || country.isEmpty) return label;
    return '$label · ${s.account.placeName(country, city, lang)}';
  }

  /// Текст записи: подключение, переход, неудачная попытка подключения или подбора (код — тем же текстом ошибки, что
  /// был на экране, [vpnErrorText]), восстановление после смены сети.
  String _line(AppLocalizations l, VpnSwitch r) {
    final lang = l.localeName;
    final to = r.toLabel == null
        ? null
        : _title(r.toLabel!, r.toCountry, r.toCity, lang);
    final from = r.fromLabel == null
        ? null
        : _title(r.fromLabel!, r.fromCountry, r.fromCity, lang);
    if (r.reason == 'block_check' && from != null) {
      // Итог проверок блокировки: что, похоже, блокирует сеть, и через что подключено сейчас (если подключено).
      final verdict = vpnErrorText(l, r.result);
      return to == null
          ? l.switchLogBlockCheck(from, verdict)
          : l.switchLogBlockCheckSwitched(from, verdict, to);
    }
    if (r.result != 'ok') {
      final text = vpnErrorText(l, r.result);
      if (from != null) return l.switchLogFailed(text);
      return to == null
          ? l.switchLogConnectFailed(text)
          : l.switchLogConnectFailedTo(to, text);
    }
    if (to == null) return l.switchLogFailed(vpnErrorText(l, r.result));
    if (r.reason == 'network_changed') return l.switchLogNetworkRestored(to);
    if (from == null) return l.switchLogConnect(to);
    return l.switchLogSwitch(from, to);
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.switchLogTitle)),
      body: FutureBuilder<List<VpnSwitch>>(
        future: _log,
        builder: (context, snap) {
          if (snap.connectionState != ConnectionState.done) {
            return const Center(child: CircularProgressIndicator());
          }
          final err = snap.error;
          if (err != null) {
            final code = err is VpnCommandError
                ? err.code
                : 'vpn_service_unavailable';
            return Padding(
              padding: const EdgeInsets.all(16),
              child: Text(
                vpnErrorText(l, code),
                key: const Key('switch-log-error'),
              ),
            );
          }
          final list = snap.data!.reversed.toList();
          // «Не хранить» (log_retention_days 0): служба держит журнал только в памяти — показан текущий запуск.
          final currentRunOnly =
              s.settings.value(logRetentionDaysKey) == logRetentionOff;
          final note = currentRunOnly
              ? Padding(
                  padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
                  child: Text(
                    l.switchLogCurrentRunOnly,
                    key: const Key('switch-log-current-run'),
                  ),
                )
              : null;
          if (list.isEmpty) {
            return ListView(
              padding: screenPadding(context),
              children: [
                ?note,
                Padding(
                  padding: const EdgeInsets.all(16),
                  child: Text(
                    l.switchLogEmpty,
                    key: const Key('switch-log-empty'),
                  ),
                ),
              ],
            );
          }
          return ListView(
            padding: screenPadding(context),
            children: [
              ?note,
              for (final r in list)
                ListTile(
                  title: Text(_line(l, r)),
                  subtitle: Text(
                    [
                      formatDateTime(
                        context,
                        DateTime.fromMillisecondsSinceEpoch(r.atMillis),
                      ),
                      switchReasonText(l, r.reason),
                      if (r.probed > 0) l.switchLogProbe(r.probed, r.answered),
                    ].join(' · '),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }
}

/// Причина перехода по коду службы; незнакомая (новая версия службы) — сам код.
String switchReasonText(AppLocalizations l, String reason) => switch (reason) {
  'connect_last_working' => l.switchLogReasonConnectLastWorking,
  'connect_fastest' => l.switchLogReasonConnectFastest,
  'connect_manual' => l.switchLogReasonConnectManual,
  'connect_failed' => l.switchLogReasonConnectFailed,
  'network_changed' => l.switchLogReasonNetworkChanged,
  'check_failed' => l.switchLogReasonCheckFailed,
  'primary_back' => l.switchLogReasonPrimaryBack,
  'user_revert' => l.switchLogReasonUserRevert,
  'choice_changed' => l.switchLogReasonChoiceChanged,
  'feed_changed' => l.switchLogReasonFeedChanged,
  'block_check' => l.switchLogReasonBlockCheck,
  _ => reason,
};

/// Строки журнала переключений для диагностики (без адресов): время UTC, причина, с чего на что, замер, результат;
/// у отказа — и текст, который видел пользователь ([shown]: код → текст на его языке).
List<String> switchLogLines(
  List<VpnSwitch> log, {
  String Function(String code)? shown,
}) => [
  for (final r in log)
    'switch ${DateTime.fromMillisecondsSinceEpoch(r.atMillis, isUtc: true).toIso8601String()} ${r.reason}: '
        '${r.fromLabel ?? '-'} (${r.fromCountry ?? '-'}/${r.fromCity ?? '-'}) -> '
        '${r.toLabel ?? '-'} (${r.toCountry ?? '-'}/${r.toCity ?? '-'}) '
        'probed=${r.probed} answered=${r.answered}${r.millis == null ? '' : ' millis=${r.millis}'} result=${r.result}'
        '${r.result == 'ok' || shown == null ? '' : ' shown="${shown(r.result)}"'}',
];
