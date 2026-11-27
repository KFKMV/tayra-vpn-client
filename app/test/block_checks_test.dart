// Проверки блокировок глазами интерфейса (Ф2-3): итоги службы → очередь отчётов (имя входа — из своей ленты),
// строка журнала переключений и подсказка на экране отказа. Сами проверки 1–6 — в ядре (core/blockcheck, Go-тесты
// на стенде с ложным DPI) и в службе (BlockChecksTest).
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/errors/error_text.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/reports/block_report_intake.dart';
import 'package:tayra_vpn/src/reports/block_report_queue.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

VpnBlockReport pending(
  String id, {
  String node = 'de-1',
  String endpoint = 'vless-reality',
  String profile = 'vless_reality',
  String verdict = 'one_name',
}) => VpnBlockReport(
  reportId: id,
  checkedAtMillis: DateTime.now().toUtc().millisecondsSinceEpoch,
  networkType: 'mobile',
  node: node,
  endpointId: endpoint,
  profile: profile,
  checks: [
    for (var i = 1; i <= 6; i++)
      VpnBlockCheckItem(
        check: i,
        result: i == 2 ? 'reset' : (i == 3 ? 'skipped' : 'ok'),
        ms: i == 3 ? null : 100 + i,
      ),
  ],
  verdict: verdict,
  fallback: 'trojan',
);

class FakeSource implements BlockReportSource {
  final items = <VpnBlockReport>[];
  final acked = <String>[];
  String? failTake;
  String? failAck;

  @override
  Future<List<VpnBlockReport>> blockReports() async {
    if (failTake != null) throw VpnCommandError(failTake!, 'x');
    return List.of(items);
  }

  @override
  Future<void> ackBlockReports(List<String> reportIds) async {
    if (failAck != null) throw VpnCommandError(failAck!, 'x');
    acked.addAll(reportIds);
    items.removeWhere((r) => reportIds.contains(r.reportId));
  }
}

NativeConfig feed() =>
    NativeConfig.fromJson(jsonDecode(contract('native-v1-app-trojan-pinned')));

AppLocalizations ru() => lookupAppLocalizations(const Locale('ru'));

void main() {
  late FakeSource src;
  late MemoryQueueStore store;
  late AppLog log;
  late BlockReportQueue queue;
  late BlockReportIntake intake;

  setUp(() {
    src = FakeSource();
    store = MemoryQueueStore();
    log = AppLog();
    queue = BlockReportQueue(store, log);
    intake = BlockReportIntake(src, queue, log);
  });

  List<Map<String, Object?>> queued() => [
    for (final i in jsonDecode(store.value ?? '[]') as List)
      (i as Map<String, Object?>)['report'] as Map<String, Object?>,
  ];

  test(
    'reports get the entry name from the feed, the app version and the checks',
    () async {
      src.items.addAll([
        pending('r1'),
        pending(
          'r2',
          node: 'fi-1',
          endpoint: 'shadowtls',
          profile: 'ss_shadowtls',
        ),
        pending('r3', node: 'de-1', endpoint: 'gone', profile: 'trojan'),
      ]);
      final r = await intake.take(deviceId: 11, feed: feed(), reportsOn: true);
      expect(r.queued, 3);
      expect(src.acked, ['r1', 'r2', 'r3']);
      final q = queued();
      final entry = q[0]['entry'] as Map<String, Object?>;
      expect(entry, {
        'node': 'de-1',
        'endpoint_id': 'vless-reality',
        'protocol': 'vless_reality',
        'server_name': 'www.example.com',
      });
      // ShadowTLS — имя в его ClientHello.
      expect((q[1]['entry'] as Map)['server_name'], 'www.example.org');
      // Входа в ленте уже нет — без имени, строкой в журнале (имени в строке нет).
      expect((q[2]['entry'] as Map)['server_name'], '');
      expect(
        log.entries.map((e) => e.message),
        contains(
          'block report r3: entry de-1/gone is not in the feed now, sent without its name',
        ),
      );
      expect(q[0]['client_version'], BlockReportIntake.clientVersion);
      expect(q[0]['verdict'], 'one_name');
      expect(q[0]['fallback'], 'trojan');
      final checks = q[0]['checks'] as List;
      expect(checks, hasLength(6));
      expect(checks[1], {'check': 2, 'result': 'reset', 'ms': 102});
      expect(checks[2], {'check': 3, 'result': 'skipped'});
      // Имён и адресов в журнале нет.
      for (final e in log.entries) {
        expect(e.message, isNot(contains('example')));
      }
    },
  );

  test('reports off for the device: dropped in the app, acknowledged to the service', () async {
    src.items.add(pending('r1'));
    final r = await intake.take(deviceId: 11, feed: feed(), reportsOn: false);
    expect(r.dropped, 1);
    expect(src.acked, ['r1']);
    expect(await queue.length, 0);
  });

  test('no app device: reports wait in the service', () async {
    src.items.add(pending('r1'));
    final r = await intake.take(deviceId: null, feed: feed(), reportsOn: null);
    expect(r.waiting, 1);
    expect(src.acked, isEmpty);
    expect(await queue.length, 0);
  });

  test('service errors are logged and nothing is lost', () async {
    src.items.add(pending('r1'));
    src.failTake = 'vpn_service_unavailable';
    expect(
      (await intake.take(deviceId: 11, feed: feed(), reportsOn: true)).queued,
      0,
    );
    src.failTake = null;
    src.failAck = 'vpn_service_unavailable';
    expect(
      (await intake.take(deviceId: 11, feed: feed(), reportsOn: true)).queued,
      1,
    );
    // Подтверждение не дошло: итог придёт снова, очередь заменит его по report_id — без дубля.
    src.failAck = null;
    await intake.take(deviceId: 11, feed: feed(), reportsOn: true);
    expect(await queue.length, 1);
    expect(src.items, isEmpty);
    expect(
      log.entries.map((e) => e.message),
      contains(startsWith('block reports are not acknowledged')),
    );
  });

  // Панель пока не принимает protocol_reset (VPN-system clientreports.Verdicts): отчёт уходит с undetermined и
  // строкой в журнале, проверки — как есть; иначе панель отклонила бы его целиком.
  test(
    'protocol_reset goes to the panel as undetermined until it accepts it',
    () async {
      src.items.add(pending('r1', verdict: 'protocol_reset'));
      final r = await intake.take(deviceId: 11, feed: feed(), reportsOn: true);
      expect(r.queued, 1);
      final q = queued();
      expect(q.single['verdict'], 'undetermined');
      expect((q.single['checks'] as List)[1], {
        'check': 2,
        'result': 'reset',
        'ms': 102,
      });
      expect(
        log.entries.map((e) => e.message),
        contains(
          'block report r1: verdict protocol_reset is sent as undetermined: the panel does not accept it yet (checks 1-6 as they are)',
        ),
      );
    },
  );

  test('verdict texts and journal codes in ru', () {
    final l = ru();
    expect(
      vpnErrorText(l, 'block_ip_port'),
      'Похоже, провайдер блокирует адрес сервера',
    );
    expect(vpnErrorText(l, 'block_sni_zone'), contains('группу имён'));
    expect(
      blockAdviceText(l, 'node_label'),
      'Выберите другой протокол или «Авто».',
    );
    // Полевые отчёты 11–12.11.2026: рукопожатие проходит, передачу обрывают — протокол узнан.
    expect(
      vpnErrorText(l, 'block_protocol_reset'),
      'Похоже, провайдер распознаёт и обрывает этот протокол',
    );
    expect(
      blockAdviceText(l, 'protocol_reset'),
      'Выберите другой протокол или «Авто».',
    );
    expect(blockVerdictText(l, 'future_verdict'), l.blockVerdictUndetermined);
    // Незнакомый код с префиксом block_ — как любой незнакомый код: текст источника и код.
    expect(vpnErrorText(l, 'block_future'), 'block_future (block_future)');
  });

  testWidgets(
    'home refresh takes the service results, sends the report and acknowledges them',
    (tester) async {
      final p = FakePanel()
        ..on(
          'POST /v1/devices/11/block-reports',
          201,
          '{"report_id": "8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f", "duplicate": false}',
        );
      final h = await harness(token: 't', device: deviceRecord(), panel: p);
      h.bridge.pendingBlockReports.add(
        pending(
          '8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f',
          endpoint: 'trojan-ws',
          profile: 'trojan',
        ),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      expect(h.bridge.acked, ['8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f']);
      final body = p.lastBody('POST /v1/devices/11/block-reports');
      expect((body['entry'] as Map)['server_name'], 'de.example.net');
      expect(body['verdict'], 'one_name');
      expect(await h.services.reports.length, 0);
    },
  );

  testWidgets('failure screen: what seems blocked and what to do', (
    tester,
  ) async {
    final h = await harness(token: 't', device: deviceRecord());
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    h.services.vpn.onStatus(
      vpnStatus(
        VpnStateKind.failed,
        errorCode: 'no_working_endpoint',
        action: ManualAction.retry,
        blockCheck: VpnBlockCheck(
          verdict: 'ip_port',
          atMillis: 1,
          label: 'Trojan',
          country: 'DE',
          city: 'Nuremberg',
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Looks like your provider blocks the server address. Choose «Auto» or another place: another server will do.',
      ),
      findsOneWidget,
    );
    // Без итога проверок — только текст отказа.
    h.services.vpn.onStatus(
      vpnStatus(VpnStateKind.failed, errorCode: 'no_working_endpoint'),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('vpn-block-check')), findsNothing);
  });

  testWidgets(
    'switch log: the block check line with the entry, verdict and the fallback',
    (tester) async {
      final h = await harness(token: 't', device: deviceRecord());
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      h.bridge.switches.addAll([
        VpnSwitch(
          atMillis: DateTime.utc(2026, 10, 26, 9).millisecondsSinceEpoch,
          fromLabel: 'Trojan',
          fromCountry: 'DE',
          fromCity: 'Nuremberg',
          toLabel: 'VLESS Reality',
          toCountry: 'DE',
          toCity: 'Nuremberg',
          reason: 'block_check',
          probed: 6,
          answered: 3,
          result: 'block_sni_zone',
        ),
        VpnSwitch(
          atMillis: DateTime.utc(2026, 10, 26, 10).millisecondsSinceEpoch,
          fromLabel: 'Hysteria2',
          fromCountry: 'DE',
          fromCity: 'Nuremberg',
          reason: 'block_check',
          probed: 5,
          answered: 4,
          result: 'block_throttling',
        ),
      ]);
      await tester.tap(find.byKey(const Key('open-switch-log')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining(
          'Looks like your provider blocks a whole group of our server names — switched to VLESS Reality',
        ),
        findsOneWidget,
      );
      expect(
        find.textContaining(
          'Looks like your provider slows down the connection to the server',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('block check'), findsNWidgets(2));
    },
  );
}
