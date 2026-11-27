// Итоги проверок блокировки от службы :vpn → очередь отчётов (S10; VPN-system docs/19, «Определение блокировки по
// имени (SNI)»; docs/07-configuration.md, «Проверки блокировок»). Проверки 1–6 делает ядро в службе (BlockChecks.kt,
// core/blockcheck); служба хранит итоги, пока интерфейс их не заберёт, и удаляет только после подтверждения.
//
// Правила:
//   - имя входа (`entry.server_name`) интерфейс берёт из своей ленты по ноде и входу: процесс :vpn параметров серверов
//     интерфейсу не передаёт. Входа в ленте уже нет (лента сменилась) — отчёт уходит с `""` и строкой в журнале;
//   - номера устройства нет (устройства `app` на этом телефоне нет) — итоги ждут в службе, строка в журнале;
//   - настройка устройства «Отчёты о блокировках» (`block_reports`) выключена — итог в очередь не ставится, служба его
//     удаляет (строка в журнале); настройка не загружена — отчёт ставится, панель ответит `block_reports_off`, если
//     она выключена (очередь удалит его с причиной);
//   - отчёт не той формы — ошибка программы: строка `error`, итог удаляется (повтор его не исправит);
//   - вывод, которого панель ещё не принимает ([panelPendingVerdicts]), уходит с `undetermined` и строкой в журнале:
//     иначе панель отклонила бы отчёт целиком (`report_invalid`), а проверки 1–6 в нём — как есть.

import 'package:tayra_api/tayra_api.dart';

import '../log.dart';
import '../version.dart';
import '../vpn/vpn_controller.dart';
import 'block_report_queue.dart';

/// Итог приёма: сколько поставлено в очередь, отброшено и оставлено в службе.
class IntakeResult {
  const IntakeResult({
    required this.queued,
    required this.dropped,
    required this.waiting,
  });

  final int queued;
  final int dropped;
  final int waiting;
}

class BlockReportIntake {
  BlockReportIntake(this._source, this._queue, this._log);

  final BlockReportSource _source;
  final BlockReportQueue _queue;
  final AppLog _log;

  /// Выводы службы, которых панель пока не принимает (VPN-system `clientreports.Verdicts`, OpenAPI `BlockReport.verdict`),
  /// и что уходит вместо них. `protocol_reset` (25.11.2026, core/blockcheck) — до изменения панели: отчёт уходит с
  /// `undetermined`, по проверкам 1–6 (проверка 2 — `ok`, 6 — `reset`) панель видит обрыв. Убрать запись, когда панель примет вывод
  /// (docs/07-configuration.md, «Проверки блокировок»).
  static const panelPendingVerdicts = {'protocol_reset': 'undetermined'};

  /// Версия приложения в отчёте (`client_version`), как в User-Agent: `0.1.4 (5)`.
  static const clientVersion = '$appVersionName ($appVersionCode)';

  /// Забирает итоги службы в очередь. [deviceId] — устройство `app` этого телефона (null — нет); [feed] — лента
  /// интерфейса (имя входа); [reportsOn] — настройка устройства `block_reports` (null — не загружена).
  Future<IntakeResult> take({
    required int? deviceId,
    required NativeConfig? feed,
    required bool? reportsOn,
  }) async {
    final List<VpnBlockReport> list;
    try {
      list = await _source.blockReports();
    } on VpnCommandError catch (e) {
      _log.warn(
        'block reports are not taken from the vpn service (${e.code}): they wait there',
      );
      return const IntakeResult(queued: 0, dropped: 0, waiting: 0);
    }
    if (list.isEmpty) {
      return const IntakeResult(queued: 0, dropped: 0, waiting: 0);
    }
    if (deviceId == null) {
      _log.info(
        'block reports: no app device on this phone, ${list.length} wait in the vpn service',
      );
      return IntakeResult(queued: 0, dropped: 0, waiting: list.length);
    }
    final done = <String>[];
    var queued = 0, dropped = 0;
    for (final r in list) {
      if (reportsOn == false) {
        _log.info(
          'block report ${r.reportId} not queued: block reports are off for this device',
        );
        done.add(r.reportId);
        dropped++;
        continue;
      }
      final name = serverNameOf(feed, r.node, r.endpointId);
      if (name == null) {
        _log.warn(
          'block report ${r.reportId}: entry ${r.node}/${r.endpointId} is not in the feed now, sent without its name',
        );
      }
      if (panelPendingVerdicts[r.verdict] case final sent?) {
        _log.info(
          'block report ${r.reportId}: verdict ${r.verdict} is sent as $sent: the panel does not accept it yet (checks 1-6 as they are)',
        );
      }
      try {
        await _queue.add(deviceId, reportOf(r, name ?? ''));
        queued++;
      } on ArgumentError catch (e) {
        // Форма отчёта неверна (ошибка программы): очередь уже написала причину; повтор её не исправит.
        _log.error('block report ${r.reportId} dropped: ${e.message}');
        dropped++;
      }
      done.add(r.reportId);
    }
    try {
      await _source.ackBlockReports(done);
    } on VpnCommandError catch (e) {
      // Служба не удалила итоги: в следующий раз они придут снова, очередь заменит их по report_id (без дублей).
      _log.warn(
        'block reports are not acknowledged to the vpn service (${e.code}): they come again, the queue replaces them',
      );
    }
    return IntakeResult(queued: queued, dropped: dropped, waiting: 0);
  }

  /// Отчёт панели (BlockReport) из итога службы с именем входа [serverName].
  static BlockReport reportOf(VpnBlockReport r, String serverName) =>
      BlockReport(
        reportId: r.reportId,
        checkedAt: DateTime.fromMillisecondsSinceEpoch(
          r.checkedAtMillis,
          isUtc: true,
        ),
        clientVersion: clientVersion,
        networkType: r.networkType,
        entry: ReportEntry(
          node: r.node,
          endpointId: r.endpointId,
          protocol: r.profile,
          serverName: serverName,
        ),
        checks: [
          for (final c in r.checks)
            CheckResult(
              check: c.check,
              result: c.result,
              bytes: c.bytes,
              ms: c.ms,
            ),
        ],
        verdict: panelPendingVerdicts[r.verdict] ?? r.verdict,
        fallback: r.fallback,
      );

  /// Имя в ClientHello рабочего имени входа (ShadowTLS — его имя, иначе server_name); входа нет — null, своего имени у
  /// входа нет — `""`.
  static String? serverNameOf(NativeConfig? feed, String node, String id) {
    for (final n in feed?.nodes ?? const <NativeNode>[]) {
      if (n.name != node) continue;
      for (final e in n.endpoints) {
        if (e.endpoint.id != id) continue;
        return e.endpoint.shadowTls?.serverName ?? e.endpoint.serverName ?? '';
      }
    }
    return null;
  }
}
