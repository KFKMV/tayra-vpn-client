// Очередь отчётов о блокировках (VPN-system docs/19, «Определение блокировки по имени (SNI)»; docs/12): отчёт
// отправляется через рабочий путь или позже, когда связь появится. Проверки 1–6 делают ядро и служба :vpn (Ф2-3,
// docs/07-configuration.md, «Проверки блокировок»), итоги в очередь ставит block_report_intake.dart; здесь — очередь и
// отправка. Пока VPN-служба не встроена, очередь живёт в процессе интерфейса (SharedPreferences, ключ
// `queue.block_reports`); перенос в `:vpn` — вместе с журналом переключений (docs/03-storage-and-secrets.md).
//
// Правила (docs/07-configuration.md, «Очередь отчётов о блокировках»):
//   - не больше [BlockReportQueue.maxItems] отчётов: новый вытесняет самый старый — строкой в журнале;
//   - отчёт старше [BlockReportQueue.maxAge] не отправляется (панель отклонила бы его `report_invalid`) — удаляется со
//     строкой в журнале;
//   - ответ 200 (`duplicate`) и 201 — отчёт дошёл, удаляется;
//   - отказ, который повтор не исправит (`report_invalid`, `block_report_node_unknown`, `device_not_found`,
//     `device_not_app`, `block_reports_off`), — отчёт удаляется с причиной в журнале;
//   - остальное (нет сети, 5xx, частота, сессия) — отчёт остаётся, отправка прерывается до следующего раза.
//
// Чистый Dart: проверяет test/block_report_queue_test.dart.

import 'dart:convert';

import 'package:tayra_api/tayra_api.dart';

import '../log.dart';

/// Хранилище строки очереди (SharedPreferences в приложении, память в тестах).
abstract interface class QueueStore {
  Future<String?> read();
  Future<void> write(String value);
}

class MemoryQueueStore implements QueueStore {
  String? value;

  @override
  Future<String?> read() async => value;

  @override
  Future<void> write(String v) async => value = v;
}

class _Item {
  _Item(this.deviceId, this.report);

  final int deviceId;
  final BlockReport report;

  Map<String, Object?> toJson() => {
    'device_id': deviceId,
    'report': report.toJson(),
  };
}

/// Итог отправки очереди.
class FlushResult {
  FlushResult({
    required this.sent,
    required this.dropped,
    required this.left,
    this.stoppedBy,
  });

  final int sent;
  final int dropped;
  final int left;

  /// Код, на котором отправка прервалась (отчёт остался); null — дошла до конца.
  final String? stoppedBy;
}

class BlockReportQueue {
  BlockReportQueue(
    this._store,
    this._log, {
    this.maxItems = defaultMaxItems,
    this.maxAge = defaultMaxAge,
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  /// Сколько отчётов хранится по умолчанию.
  static const defaultMaxItems = 50;

  /// Сколько отчёт ждёт отправки по умолчанию: меньше срока хранения панели (`BLOCK_REPORT_RETENTION`, 30 дней).
  static const defaultMaxAge = Duration(days: 7);

  /// Отказы, после которых отчёт удаляется: повтор их не исправит.
  static const permanent = {
    'report_invalid',
    'block_report_node_unknown',
    'device_not_found',
    'device_not_app',
    'block_reports_off',
    'device_id_invalid',
  };

  final QueueStore _store;
  final AppLog _log;
  final int maxItems;
  final Duration maxAge;
  final DateTime Function() _now;

  Future<List<_Item>> _load() async {
    final raw = await _store.read();
    if (raw == null || raw.isEmpty) return [];
    try {
      final r = JsonReader.of({'items': jsonDecode(raw)}, 'queue');
      return r.list('items', (v, p) {
        final i = JsonReader.of(v, p);
        return _Item(
          i.integer('device_id'),
          BlockReport.fromJson(i.object('report')),
        );
      });
    } on FormatException catch (e) {
      // Запись испорчена (другая версия приложения): очередь начинается заново, причина — в журнале.
      _log.error('block report queue is unreadable and is reset: ${e.message}');
      await _store.write('[]');
      return [];
    }
  }

  Future<void> _save(List<_Item> items) =>
      _store.write(jsonEncode([for (final i in items) i.toJson()]));

  Future<int> get length async => (await _load()).length;

  /// Ставит отчёт в очередь. Отчёт не той формы — ошибка программы ([ArgumentError]), в очередь не попадает.
  Future<void> add(int deviceId, BlockReport report) async {
    final problems = report.problems();
    if (problems.isNotEmpty) {
      _log.error(
        'block report ${report.reportId} is malformed: ${problems.join('; ')}',
      );
      throw ArgumentError('block report is malformed: ${problems.join('; ')}');
    }
    final items = await _load();
    items.removeWhere((i) => i.report.reportId == report.reportId);
    items.add(_Item(deviceId, report));
    while (items.length > maxItems) {
      final old = items.removeAt(0);
      _log.warn(
        'block report queue is full ($maxItems): the oldest report ${old.report.reportId} is dropped',
      );
    }
    await _save(items);
    _log.info(
      'block report ${report.reportId} queued (${items.length} in the queue)',
    );
  }

  /// Отправляет очередь по порядку через [api].
  Future<FlushResult> flush(TayraApi api) async {
    final items = await _load();
    var sent = 0, dropped = 0;
    String? stoppedBy;
    final now = _now();
    while (items.isNotEmpty) {
      final item = items.first;
      if (now.difference(item.report.checkedAt) > maxAge) {
        items.removeAt(0);
        dropped++;
        _log.warn(
          'block report ${item.report.reportId} is older than ${maxAge.inDays} days: dropped unsent',
        );
        continue;
      }
      try {
        final saved = await api.sendBlockReport(item.deviceId, item.report);
        items.removeAt(0);
        sent++;
        _log.info(
          'block report ${saved.reportId} ${saved.duplicate ? 'was already on the panel' : 'sent'}',
        );
      } on ApiException catch (e) {
        if (permanent.contains(e.code)) {
          items.removeAt(0);
          dropped++;
          _log.warn(
            'block report ${item.report.reportId} refused: ${e.code}; dropped',
          );
          continue;
        }
        stoppedBy = e.code;
        _log.info(
          'block reports not sent now (${e.code}): ${items.length} wait for the next try',
        );
        break;
      }
    }
    await _save(items);
    return FlushResult(
      sent: sent,
      dropped: dropped,
      left: items.length,
      stoppedBy: stoppedBy,
    );
  }
}
