import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/reports/block_report_queue.dart';

BlockReport report(String id, DateTime at) => BlockReport(
  reportId: id,
  checkedAt: at,
  clientVersion: '0.1.0 (1)',
  networkType: 'mobile',
  entry: ReportEntry(
    node: 'de-1',
    endpointId: 'e1',
    protocol: 'vless',
    serverName: '',
  ),
  checks: [
    for (var i = 1; i <= 6; i++) CheckResult(check: i, result: 'skipped'),
  ],
  verdict: 'undetermined',
  fallback: '',
);

TayraApi api(http.Response Function(Map<String, Object?> body) answer) =>
    TayraApi(
      endpoints: EndpointPool.single(Uri.parse('https://app.example.net')),
      userAgent: 'TayraAndroid/0.1.0 (1)',
      timeout: const Duration(seconds: 5),
      sessionToken: () => 't',
      httpClient: MockClient(
        (req) async => answer(jsonDecode(req.body) as Map<String, Object?>),
      ),
    );

http.Response error(int status, String code) =>
    http.Response(jsonEncode({'error': code, 'code': code}), status);

void main() {
  final now = DateTime.utc(2026, 10, 24, 12);

  test(
    'sent and duplicate reports leave the queue; network keeps the rest',
    () async {
      final store = MemoryQueueStore();
      final log = AppLog();
      final q = BlockReportQueue(store, log, now: () => now);
      await q.add(11, report('a', now));
      await q.add(11, report('b', now));
      await q.add(11, report('c', now));
      var n = 0;
      final r = await q.flush(
        api((b) {
          n++;
          return switch (b['report_id']) {
            'a' => http.Response('{"report_id": "a", "duplicate": true}', 200),
            'b' => http.Response('{"report_id": "b", "duplicate": false}', 201),
            _ => throw http.ClientException('no network'),
          };
        }),
      );
      expect(n, 3);
      expect(r.sent, 2);
      expect(r.left, 1);
      expect(r.stoppedBy, 'network');
      expect(await q.length, 1);
    },
  );

  test(
    'permanent refusals and old reports are dropped with a log line',
    () async {
      final log = AppLog();
      final q = BlockReportQueue(MemoryQueueStore(), log, now: () => now);
      await q.add(11, report('old', now.subtract(const Duration(days: 8))));
      await q.add(11, report('off', now));
      await q.add(11, report('later', now));
      final r = await q.flush(
        api(
          (b) => b['report_id'] == 'off'
              ? error(403, 'block_reports_off')
              : error(503, 'http_503'),
        ),
      );
      expect(r.dropped, 2);
      expect(r.left, 1);
      expect(r.stoppedBy, 'http_503');
      final messages = log.entries.map((e) => e.message).join('\n');
      expect(messages, contains('older than 7 days'));
      expect(messages, contains('block_reports_off'));
    },
  );

  test(
    'queue is bounded, a malformed report is refused, a broken record is reset',
    () async {
      final store = MemoryQueueStore();
      final log = AppLog();
      final q = BlockReportQueue(store, log, maxItems: 2, now: () => now);
      for (final id in ['1', '2', '3']) {
        await q.add(11, report(id, now));
      }
      expect(await q.length, 2);
      expect(
        log.entries.any(
          (e) => e.message.contains('oldest report 1 is dropped'),
        ),
        isTrue,
      );
      final bad = BlockReport(
        reportId: 'x',
        checkedAt: now,
        clientVersion: '0.1.0 (1)',
        networkType: 'mobile',
        entry: ReportEntry(
          node: 'n',
          endpointId: 'e',
          protocol: 'p',
          serverName: '',
        ),
        checks: const [],
        verdict: 'undetermined',
        fallback: '',
      );
      expect(() => q.add(11, bad), throwsArgumentError);
      store.value = '{broken';
      expect(await q.length, 0);
      expect(log.entries.last.level, LogLevel.error);
    },
  );
}
