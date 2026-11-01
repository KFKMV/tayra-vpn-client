// Отчёты приложения на панель — схемы OpenAPI VPN-system (BlockReport, ReportEntry, CheckResult, SavedReport,
// DiagnosticsUpload, DiagnosticsSaved; paths/reports.yaml). Проверки SNI 1–6 (VPN-system docs/19, «Определение
// блокировки по имени (SNI)») делает приложение (core/blockcheck, Ф2-3); здесь — тело отчёта и ответы.

import 'json_reader.dart';

/// Итог одной проверки (`CheckResult`).
class CheckResult {
  CheckResult({required this.check, required this.result, this.bytes, this.ms});

  factory CheckResult.fromJson(JsonReader r) => CheckResult(
    check: r.integer('check'),
    result: r.string('result'),
    bytes: r.optInt('bytes'),
    ms: r.optInt('ms'),
  );

  /// 1…6.
  final int check;

  /// `ok`, `tls_error`, `reset`, `timeout`, `frozen`, `skipped`.
  final String result;
  final int? bytes;
  final int? ms;

  static const results = {
    'ok',
    'tls_error',
    'reset',
    'timeout',
    'frozen',
    'skipped',
  };

  Map<String, Object?> toJson() => {
    'check': check,
    'result': result,
    'bytes': ?bytes,
    'ms': ?ms,
  };
}

/// Вход, который перестал передавать данные (`ReportEntry`). Имя ноды и номер входа — из ленты native-v1.
class ReportEntry {
  ReportEntry({
    required this.node,
    required this.endpointId,
    required this.protocol,
    required this.serverName,
  });

  factory ReportEntry.fromJson(JsonReader r) => ReportEntry(
    node: r.string('node'),
    endpointId: r.string('endpoint_id'),
    protocol: r.string('protocol'),
    serverName: r.string('server_name'),
  );

  final String node;
  final String endpointId;
  final String protocol;

  /// Имя в ClientHello рабочего имени входа; `""` — своего имени у входа нет. На панель — да, в журнал — нет.
  final String serverName;

  Map<String, Object?> toJson() => {
    'node': node,
    'endpoint_id': endpointId,
    'protocol': protocol,
    'server_name': serverName,
  };

  @override
  String toString() => 'ReportEntry($node, $endpointId, $protocol)';
}

/// Отчёт о блокировке входа (`BlockReport`): ровно шесть проверок, каждая один раз.
class BlockReport {
  BlockReport({
    required this.reportId,
    required this.checkedAt,
    required this.clientVersion,
    required this.networkType,
    required this.entry,
    required this.checks,
    required this.verdict,
    required this.fallback,
  });

  factory BlockReport.fromJson(JsonReader r) => BlockReport(
    reportId: r.string('report_id'),
    checkedAt: r.dateTime('checked_at'),
    clientVersion: r.string('client_version'),
    networkType: r.string('network_type'),
    entry: ReportEntry.fromJson(r.object('entry')),
    checks: r.objects('checks', CheckResult.fromJson),
    verdict: r.string('verdict'),
    fallback: r.string('fallback'),
  );

  /// UUID, созданный приложением при проверке: повтор с тем же номером не дублирует запись.
  final String reportId;
  final DateTime checkedAt;
  final String clientVersion;

  /// `wifi`, `mobile`, `ethernet`, `other`.
  final String networkType;
  final ReportEntry entry;
  final List<CheckResult> checks;

  /// `ip_port`, `one_name`, `node_label`, `sni_zone`, `throttling`, `undetermined`.
  final String verdict;

  /// Профиль native-v1, через который приложение подключено сейчас; `""` — рабочего варианта нет.
  final String fallback;

  static const networkTypes = {'wifi', 'mobile', 'ethernet', 'other'};
  static const verdicts = {
    'ip_port',
    'one_name',
    'node_label',
    'sni_zone',
    'throttling',
    'undetermined',
  };

  /// Нарушения формы отчёта до отправки (панель ответила бы 400 `report_invalid`); пусто — отчёт верный.
  List<String> problems() {
    final out = <String>[];
    if (!networkTypes.contains(networkType)) {
      out.add('network_type "$networkType"');
    }
    if (!verdicts.contains(verdict)) out.add('verdict "$verdict"');
    final seen = checks.map((c) => c.check).toSet();
    if (checks.length != 6 ||
        seen.length != 6 ||
        !seen.every((c) => c >= 1 && c <= 6)) {
      out.add('checks must be 1..6, each once');
    }
    for (final c in checks) {
      if (!CheckResult.results.contains(c.result)) {
        out.add('check ${c.check} result "${c.result}"');
      }
    }
    if (clientVersion.isEmpty || clientVersion.length > 64) {
      out.add('client_version length');
    }
    if (fallback.length > 64) out.add('fallback length');
    return out;
  }

  Map<String, Object?> toJson() => {
    'report_id': reportId,
    'checked_at': checkedAt.toUtc().toIso8601String(),
    'client_version': clientVersion,
    'network_type': networkType,
    'entry': entry.toJson(),
    'checks': [for (final c in checks) c.toJson()],
    'verdict': verdict,
    'fallback': fallback,
  };

  @override
  String toString() => 'BlockReport($reportId, $verdict)';
}

/// Ответ на отчёт о блокировке (`SavedReport`).
class SavedReport {
  SavedReport({required this.reportId, required this.duplicate});

  factory SavedReport.fromJson(JsonReader r) => SavedReport(
    reportId: r.string('report_id'),
    duplicate: r.boolean('duplicate'),
  );

  final String reportId;

  /// Такой отчёт уже был — ничего не записано (это тоже успех: отчёт дошёл раньше).
  final bool duplicate;
}

/// Журнал сохранён панелью (`DiagnosticsSaved`).
class DiagnosticsSaved {
  DiagnosticsSaved({
    required this.code,
    required this.expiresAt,
    required this.bytes,
    required this.redacted,
    required this.requestFulfilled,
    required this.replaced,
  });

  factory DiagnosticsSaved.fromJson(JsonReader r) {
    final red = r.object('redacted');
    return DiagnosticsSaved(
      code: r.string('code'),
      expiresAt: r.dateTime('expires_at'),
      bytes: r.integer('bytes'),
      redacted: {for (final k in red.keys) k: red.integer(k)},
      requestFulfilled: r.boolean('request_fulfilled'),
      replaced: r.integer('replaced'),
    );
  }

  /// Номер журнала, который пользователь называет поддержке (`D-XXXXXX`).
  final String code;
  final DateTime expiresAt;
  final int bytes;

  /// Что панель вычистила сама (вид → сколько): приложение пишет это в журнал — значит, его очистка что-то пропустила.
  final Map<String, int> redacted;
  final bool requestFulfilled;
  final int replaced;
}
