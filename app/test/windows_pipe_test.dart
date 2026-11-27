import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/platform/windows/country_names.dart';
import 'package:tayra_vpn/src/platform/windows/windows_platform.dart';
import 'package:tayra_vpn/src/platform/windows/ipc.dart';
import 'package:tayra_vpn/src/platform/windows/pipe_vpn_bridge.dart';
import 'package:tayra_vpn/src/platform/windows/win32_pipe.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

/// Канал службы Windows (docs/08-windows-architecture.md, «Канал»): протокол сверяется со схемой
/// contract/ipc/ipc-v1.schema.json (её же сверяет core/winsvc), мост — на заглушке транспорта. Настоящий канал — только
/// на Windows (CI windows.yml): без службы — `vpn_service_unavailable`, со службой из CI — `ipc_client_rejected`
/// (тест — не Tayra.exe из папки службы).

Map<String, Object?> _schema() =>
    jsonDecode(File('../contract/ipc/ipc-v1.schema.json').readAsStringSync())
        as Map<String, Object?>;

Map<String, Object?> _def(String name) =>
    (_schema()[r'$defs'] as Map<String, Object?>)[name] as Map<String, Object?>;

List<String> _enum(String name) =>
    [for (final x in _def(name)['enum'] as List<Object?>) '$x']..sort();

/// Значения поля [field] объекта схемы [def] (enum).
List<String> _enumOf(String def, String field) => [
  for (final x
      in ((_def(def)['properties'] as Map<String, Object?>)[field]
              as Map<String, Object?>)['enum']
          as List<Object?>)
    '$x',
];

/// Заглушка транспорта: ответы по методу или отказ; события — из [eventStreams] по очереди подключений.
class _FakeTransport implements PipeTransport {
  _FakeTransport(this.results, {this.error, this.eventStreams = const []});

  final Map<String, Object?> results;
  final IpcError? error;
  final List<Stream<Map<String, Object?>>> eventStreams;
  final calls = <String>[];
  final params = <String, Map<String, Object?>?>{};
  var _subscriptions = 0;

  @override
  Stream<Map<String, Object?>> events() {
    final i = _subscriptions++;
    if (i < eventStreams.length) return eventStreams[i];
    return Stream.error(
      IpcError('vpn_service_unavailable', 'no more test streams'),
    );
  }

  /// Срок, с которым вызван метод (null — обычный).
  final timeouts = <String, Duration?>{};

  @override
  Future<PipeCallResult> call(
    String method,
    Map<String, Object?>? params, {
    Duration? timeout,
  }) async {
    calls.add(method);
    this.params[method] = params;
    timeouts[method] = timeout;
    if (error != null) throw error!;
    return PipeCallResult({
      'protocol': 1,
      'build': '0.1.20+21',
      'core': '0.2.0',
      'signed': false,
    }, results[method]);
  }
}

final _status = <String, Object?>{
  'state': 'disconnected',
  'error_code': null,
  'connect_step': null,
  'current': null,
  'connected_since_ms': null,
  'kill_switch': 'off',
  'kill_switch_reason': null,
  'feed_source': false,
  'owner': 'none',
  'variants': <Object?>[],
  'place_pinned': false,
  'protocol_pinned': false,
  'feed_rev': 0,
  'settings_apply': null,
  'direct_net': null,
  'core': '0.2.0',
  'build': '0.1.20+21',
  'protocol': 1,
  'engines': [
    {
      'name': 'xray',
      'engines': ['xray'],
      'profiles': <String>[],
      'module': 'github.com/xtls/xray-core',
      'version': 'v1.260327.0',
      'license': 'MPL-2.0',
      'built': true,
    },
    {
      'name': 'sing-box',
      'engines': ['sing-box'],
      'profiles': <String>[],
      'module': 'github.com/sagernet/sing-box',
      'version': 'v1.14.3',
      'license': 'GPL-3.0-or-later',
      'built': true,
    },
  ],
};

void main() {
  test('protocol constants match contract/ipc/ipc-v1.schema.json', () {
    final s = _schema();
    expect(s['x-protocol'], ipcProtocolVersion);
    expect(s['x-max-frame'], ipcMaxFrame);
    expect(s['x-max-hello-frame'], ipcMaxHelloFrame);
    expect(s['x-max-request-frame'], ipcMaxRequestFrame);
    expect(s['x-max-request-frame-by-method'], ipcMaxRequestFrameByMethod);
    expect(s['x-max-start-feed-bytes'], ipcMaxStartFeedBytes);
    expect(s['x-request-budget'], ipcRequestBudget);
    expect(s['x-pipes'], {'cmd': ipcCmdPipe, 'events': ipcEventsPipe});
    expect(_enum('method'), [...ipcMethods]..sort());
    expect(_enum('eventName'), [...ipcEvents]..sort());
    expect(_enum('errorCode'), [...ipcErrorCodes]..sort());
    final hello = helloRequest(1, 'b')['params'] as Map<String, Object?>;
    expect(
      hello.keys.toSet(),
      (_def('helloParams')['properties'] as Map<String, Object?>).keys.toSet(),
    );
    expect(
      _status.keys.toSet(),
      (_def('status')['properties'] as Map<String, Object?>).keys.toSet(),
    );
  });

  test('frame: 4-byte little-endian length, then UTF-8 JSON; limits', () {
    final f = encodeFrame({'id': 1, 'method': 'hello'});
    final body = utf8.encode(jsonEncode({'id': 1, 'method': 'hello'}));
    expect(f.sublist(0, 4), [body.length, 0, 0, 0]);
    expect(frameLength(f.sublist(0, 4)), body.length);
    expect(utf8.decode(f.sublist(4)), '{"id":1,"method":"hello"}');
    expect(
      () => frameLength(Uint8List(4)),
      throwsA(
        isA<IpcError>().having((e) => e.code, 'code', 'ipc_frame_too_large'),
      ),
    );
    final big = Uint8List(4)
      ..buffer.asByteData().setUint32(0, ipcMaxFrame + 1, Endian.little);
    expect(
      () => frameLength(big),
      throwsA(
        isA<IpcError>().having((e) => e.code, 'code', 'ipc_frame_too_large'),
      ),
    );
    expect(ipcRequest(2, 'status'), {'id': 2, 'method': 'status'});
  });

  // Пределы запросов — те же, что у службы (core/winsvc, MaxRequestFrameFor): больше — отказ до отправки.
  test('request limits: hello 4 KiB, commands 16 KiB, feed.start 2 MiB', () {
    final tooLarge = throwsA(
      isA<IpcError>().having((e) => e.code, 'code', 'ipc_frame_too_large'),
    );
    expect(
      () => encodeFrame(helloRequest(1, 'b' * ipcMaxHelloFrame)),
      tooLarge,
    );
    expect(
      () => encodeFrame(
        ipcRequest(2, 'device.set', {'feed_url': 'x' * ipcMaxRequestFrame}),
      ),
      tooLarge,
    );
    // Самый большой feed.start — лента ровно ipcMaxStartFeedBytes в base64 с подписью — помещается в предел метода.
    final atLimit = feedStartParams(
      Uint8List(ipcMaxStartFeedBytes),
      expires: 1 << 40,
      signature: 's' * 86,
    );
    final frame = encodeFrame(ipcRequest(1 << 52, 'feed.start', atLimit));
    expect(frame.length, greaterThan(ipcMaxStartFeedBytes * 4 ~/ 3));
    expect(frame.length - 4, lessThanOrEqualTo(ipcRequestLimit('feed.start')));
    expect(
      ipcRequestBudget,
      greaterThanOrEqualTo(2 * ipcRequestLimit('feed.start')),
    );
    expect(
      () => encodeFrame(ipcRequest(2, 'feed.start', {'feed': 'a' * (2 << 20)})),
      tooLarge,
    );
    // Лента на байт больше предела — отказ до кодирования, с кодом службы и размером.
    expect(
      () => feedStartParams(
        Uint8List(ipcMaxStartFeedBytes + 1),
        expires: 1,
        signature: 's',
      ),
      throwsA(
        isA<IpcError>()
            .having((e) => e.code, 'code', 'start_feed_invalid')
            .having(
              (e) => e.message,
              'message',
              'the start feed is 1048577 bytes, limit 1048576',
            ),
      ),
    );
  });

  test(
    'response: result by id, error code first, malformed is ipc_frame_invalid',
    () {
      Uint8List b(Object v) => utf8.encode(jsonEncode(v));
      expect(responseResult(b({'id': 2, 'result': 5}), 2), 5);
      expect(
        () => responseResult(
          b({
            'id': 0,
            'error': {'code': 'ipc_client_rejected', 'message': 'no'},
          }),
          1,
        ),
        throwsA(
          isA<IpcError>().having((e) => e.code, 'code', 'ipc_client_rejected'),
        ),
      );
      for (final bad in [
        utf8.encode('not json'),
        b([1]),
        b({'id': 3, 'result': 1}),
        b({'id': 2}),
        b({
          'id': 2,
          'error': {'message': 'no code'},
        }),
      ]) {
        expect(
          () => responseResult(bad, 2),
          throwsA(
            isA<IpcError>().having((e) => e.code, 'code', 'ipc_frame_invalid'),
          ),
        );
      }
    },
  );

  test('bridge: status and engines from the service, the build is logged once', () async {
    final log = AppLog();
    final t = _FakeTransport({'status': _status});
    final b = PipeVpnBridge(log: log, transport: t);
    final s = await b.status();
    expect(s.state, VpnStateKind.disconnected);
    expect(s.serviceBound, isTrue);
    expect(s.variants, isEmpty);
    final e = await b.engines();
    expect(
      [for (final x in e) '${x.name} ${x.version} ${x.built}'],
      ['xray v1.260327.0 true', 'sing-box v1.14.3 true'],
    );
    expect(t.calls, ['status', 'status']);
    final lines = [
      for (final x in log.entries)
        if (x.message.startsWith('vpn service: build')) x.message,
    ];
    expect(lines, [
      'vpn service: build 0.1.20+21, core 0.2.0, ipc protocol 1, signed false',
    ]);
    // Разрешения VPN у Windows нет: запрос не нужен.
    expect(await b.vpnPermissionNeeded(), isFalse);
    expect(await b.requestPermission(), isTrue);
  });

  test('bridge: commands the service does not have yet are not_supported_on_windows without a call', () async {
    final t = _FakeTransport({'status': _status});
    final b = PipeVpnBridge(log: AppLog(), transport: t);
    final commands = <String, Future<Object?> Function()>{
      'probeAll': b.probeAll,
      'revert': b.revert,
      'switchLog': b.switchLog,
      'blockReports': b.blockReports,
      'ackBlockReports': () => b.ackBlockReports(const []),
      'leakProtection': b.leakProtection,
      'recordConnectFailure': () => b.recordConnectFailure('x'),
      'handFeed': () => b.handFeed(Uint8List(0), null),
    };
    for (final MapEntry(:key, :value) in commands.entries) {
      await expectLater(
        value(),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            key,
            'not_supported_on_windows',
          ),
        ),
      );
    }
    expect(t.calls, isEmpty);
  });

  test('bridge: channel errors keep their code; unknown state is ipc_frame_invalid', () async {
    for (final code in [
      'vpn_service_unavailable',
      'vpn_service_spoofed',
      'ipc_client_rejected',
      'ipc_version_mismatch',
    ]) {
      final b = PipeVpnBridge(
        log: AppLog(),
        transport: _FakeTransport(const {}, error: IpcError(code, 'm')),
      );
      await expectLater(
        b.status(),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', code)),
      );
    }
    final b = PipeVpnBridge(
      log: AppLog(),
      transport: _FakeTransport({
        'status': {..._status, 'state': 'warping'},
      }),
    );
    await expectLater(
      b.status(),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'ipc_frame_invalid',
        ),
      ),
    );
  });

  test(
    'bridge: connect, disconnect, device and wg key go to the service',
    () async {
      final t = _FakeTransport({
        'connect': <String, Object?>{},
        'disconnect': <String, Object?>{},
        'device.set': <String, Object?>{},
        'device.clear': <String, Object?>{},
        'wg.key': {'public_key': 'cHViLWtleQ=='},
      });
      final log = AppLog();
      final b = PipeVpnBridge(log: log, transport: t);
      await b.connect();
      await b.disconnect();
      await b.setFeedSource(
        FeedSource(
          configUrl: 'https://panel.example/sub/secret/native',
          deviceId: 7,
          subEndpoints: const ['https://sub2.example'],
          userAgent: 'TayraWindows/0.9.0',
          timeoutSeconds: 20,
          primaryRetryMinutes: 10,
        ),
      );
      await b.clearFeedSource();
      expect(await b.wgPublicKey(true), 'cHViLWtleQ==');
      expect(t.calls, [
        'connect',
        'disconnect',
        'device.set',
        'device.clear',
        'wg.key',
      ]);
      expect(t.params['device.set'], {
        'feed_url': 'https://panel.example/sub/secret/native',
      });
      expect(t.params['wg.key'], {'rotate': true});
      // Адрес ленты — секрет: в журнал не попадает; что резервные адреса не используются — сказано.
      final text = [for (final e in log.entries) e.message].join('\n');
      expect(text, isNot(contains('secret')));
      expect(text, contains('1 reserve subscription address(es) are not used'));
    },
  );

  test('status from the service: states, failure action, variants, kill switch holding', () {
    final s = vpnStatusFromService({
      ..._status,
      'state': 'failed',
      'error_code': 'place_not_responding',
      'kill_switch': 'holding',
      'kill_switch_reason': 'connection_lost',
      'place_pinned': true,
      'variants': [
        {
          'key': 'de-1/trojan-ws',
          'country': 'DE',
          'city': 'Nuremberg',
          'profile': 'trojan',
          'profile_label': 'Trojan',
          'choice_place': true,
          'choice_protocol': true,
          'status': '',
        },
      ],
    });
    expect(s.state, VpnStateKind.failed);
    expect(s.errorCode, 'place_not_responding');
    expect(s.action, ManualAction.pickPlaceAuto);
    expect(s.hold?.reason, killSwitchHoldReason);
    expect(s.hold?.mode, 'blocked');
    expect(isKillSwitchHold(s.hold), isTrue);
    // Интернет закрыт с включения компьютера (решение 03.11.2026): своя причина — свой текст и предупреждение всегда.
    final boot = vpnStatusFromService({
      ..._status,
      'state': 'failed',
      'error_code': 'network_unavailable',
      'kill_switch': 'holding',
      'kill_switch_reason': 'boot_connect',
    });
    expect(boot.hold?.reason, killSwitchBootHoldReason);
    expect(boot.hold?.mode, 'blocked');
    expect(isKillSwitchHold(boot.hold), isTrue);
    expect(s.placePinned, isTrue);
    expect(s.variants.single.node, 'de-1');
    final c = vpnStatusFromService({
      ..._status,
      'state': 'connected',
      'current': 'de-1/trojan-ws',
      'connected_since_ms': 1700000000000,
      'kill_switch': 'on',
    });
    expect(c.state, VpnStateKind.connected);
    expect(c.errorCode, isNull);
    expect(c.current, 'de-1/trojan-ws');
    expect(c.connectedSinceMillis, 1700000000000);
    expect(c.hold, isNull);
    for (final st in _enumOf('status', 'state')) {
      expect(
        () => vpnStatusFromService({..._status, 'state': st}),
        returnsNormally,
      );
    }
  });

  // Настройки устройства при подключённом VPN (полевой журнал 0.9.3): итог применения службой — тот же VpnSettingsApply,
  // что у Android; его ждёт экран «Настройки устройства».
  test('status from the service: settings_apply of the running vpn', () {
    expect(vpnStatusFromService(_status).settingsApply, isNull);
    final ok = vpnStatusFromService({
      ..._status,
      'state': 'connected',
      'settings_apply': {'at_ms': 1700000000001, 'result': 'applied'},
    }).settingsApply!;
    expect(ok.atMillis, 1700000000001);
    expect(ok.result, 'applied');
    expect(ok.code, isNull);
    final failed = vpnStatusFromService({
      ..._status,
      'state': 'failed',
      'error_code': 'engine_start_failed',
      'settings_apply': {
        'at_ms': 1700000000002,
        'result': 'failed',
        'code': 'engine_start_failed',
      },
    }).settingsApply!;
    expect(failed.result, 'failed');
    expect(failed.code, 'engine_start_failed');
    final results = _enumOf('settingsApply', 'result');
    expect(results, ['applied', 'pending', 'failed']);
    for (final bad in [
      {'result': 'applied'},
      {'at_ms': 'x', 'result': 'applied'},
      {'at_ms': 1, 'result': 'failed', 'code': 5},
      'applied',
    ]) {
      expect(
        () => vpnStatusFromService({..._status, 'settings_apply': bad}),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'ipc_frame_invalid',
          ),
        ),
      );
    }
  });

  // Проверка сети мимо туннеля службой (полевой отчёт 07.11.2026: kill switch NordVPN закрывал TCP без VPN): поле
  // direct_net по схеме, незнакомое — ipc_frame_invalid; контроллер отдаёт итог экранам, разрыв канала — итога нет.
  test(
    'status from the service: direct_net of the check outside the tunnel',
    () async {
      expect(directNetFromService(null), isNull);
      expect(_enumOf('directNet', 'result'), [
        for (final r in DirectNetResult.values) r.wire,
      ]);
      expect((_def('directNet')['required'] as List<Object?>).toSet(), {
        'result',
        'at_ms',
        'blockers',
      });
      expect(
        ((_def('directNet')['properties'] as Map<String, Object?>)['blockers']
            as Map<String, Object?>)['maxItems'],
        5,
      );
      final blocked = directNetFromService({
        'result': 'tcp_blocked',
        'at_ms': 1700000000003,
        'blockers': ['NordVPN'],
      })!;
      expect(blocked.result, DirectNetResult.tcpBlocked);
      expect(blocked.atMillis, 1700000000003);
      expect(blocked.blockers, ['NordVPN']);
      for (final bad in [
        'tcp_blocked',
        {'result': 'blocked', 'at_ms': 1, 'blockers': <Object?>[]},
        {'result': 'ok', 'blockers': <Object?>[]},
        {'result': 'ok', 'at_ms': 1},
        {
          'result': 'ok',
          'at_ms': 1,
          'blockers': [5],
        },
      ]) {
        expect(
          () => directNetFromService(bad),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'ipc_frame_invalid',
            ),
          ),
          reason: '$bad',
        );
      }

      final first = StreamController<Map<String, Object?>>();
      final t = _FakeTransport(
        {'status': _status},
        eventStreams: [first.stream],
      );
      final log = AppLog();
      final c = VpnController(
        PipeVpnBridge(log: log, transport: t, eventsRetry: Duration.zero),
        log,
      );
      addTearDown(c.dispose);
      await c.start();
      expect(c.directNet.value, isNull);
      first.add({
        'event': 'status',
        'data': {
          ..._status,
          'direct_net': {
            'result': 'tcp_blocked',
            'at_ms': 1700000000003,
            'blockers': ['NordVPN'],
          },
        },
      });
      await pumpEventQueue();
      expect(c.directNet.value, blocked);
      expect(
        [for (final e in log.entries) e.message],
        contains(
          'vpn service: direct network check tcp_blocked (other programs: NordVPN)',
        ),
      );
      // Разрыв канала: состояние службы неизвестно — итога проверки тоже нет.
      await first.close();
      await pumpEventQueue();
      expect(c.directNet.value, isNull);
    },
  );

  test('controller on windows: status by events, connect through the service, reconnect after a break', () async {
    final first = StreamController<Map<String, Object?>>();
    final second = StreamController<Map<String, Object?>>();
    final t = _FakeTransport(
      {'status': _status, 'connect': <String, Object?>{}},
      eventStreams: [first.stream, second.stream],
    );
    final log = AppLog();
    final c = VpnController(
      PipeVpnBridge(log: log, transport: t, eventsRetry: Duration.zero),
      log,
    );
    addTearDown(c.dispose);
    await c.start();
    await c.connect();
    expect(t.calls, contains('connect'));
    first.add({
      'event': 'status',
      'data': {..._status, 'state': 'connecting', 'connect_step': 'feed'},
    });
    await pumpEventQueue();
    expect(c.value.state, VpnStateKind.connecting);
    expect(c.value.connectStep, 'feed');
    // Служба закрыла канал: «служба недоступна», затем новое подключение и текущее состояние.
    await first.close();
    await pumpEventQueue();
    second.add({
      'event': 'status',
      'data': {
        ..._status,
        'state': 'connected',
        'current': 'de-1/trojan-ws',
        'kill_switch': 'on',
      },
    });
    await pumpEventQueue();
    expect(c.value.state, VpnStateKind.connected);
    expect(c.value.serviceBound, isTrue);
    expect(
      [for (final e in log.entries) e.message],
      contains(
        startsWith(
          'vpn service events are not available (vpn_service_unavailable, 1 time(s))',
        ),
      ),
    );
    await second.close();
  });

  test('W2 results match contract/ipc: device id, feed and log', () {
    Set<String> props(String def) =>
        (_def(def)['properties'] as Map<String, Object?>).keys.toSet();
    expect(props('deviceIdResult'), {'device_id', 'model'});
    expect(props('feedResult'), {
      'body',
      'etag',
      'fetched_at_ms',
      'from_cache',
      'error_code',
    });
    expect(props('logResult'), {'lines'});
    expect(_enumOf('status', 'owner')..sort(), ['none', 'other', 'self']);
    for (final o in _enumOf('status', 'owner')) {
      expect(() => vpnOwnerFromService(o), returnsNormally);
    }
    expect(
      () => vpnOwnerFromService('admin'),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'ipc_frame_invalid',
        ),
      ),
    );
  });

  test('bridge: the service found its connect-at-start record damaged (audit D1): warning line and the problem for the screens', () async {
    final t = _FakeTransport({
      'log.retention': {'days': 0, 'changed': false},
      'boot.connect': {
        'enabled': true,
        'changed': false,
        'problem': 'the saved setting is damaged',
        'recovered': true,
      },
    });
    final log = AppLog();
    final b = PipeVpnBridge(log: log, transport: t);
    expect(b.bootConnectProblem.value, isNull);
    await b.setServiceSettings(
      ServiceSettings(
        checksWhileAsleep: false,
        logRetentionDays: 0,
        blockNotice: false,
        blockChecks: true,
        alwaysOnPause: true,
        connectOnBoot: true,
      ),
    );
    final p = b.bootConnectProblem.value!;
    expect(p.recovered, isTrue);
    expect(p.reason, 'the saved setting is damaged');
    expect(
      log.entries.map((e) => e.message),
      contains(
        'vpn service: its connect-at-start record was damaged (the saved setting is damaged); it used the last good copy and has it written again now',
      ),
    );
  });

  test('bridge: log retention and connect at windows start go to the service (log.retention, boot.connect), again when this user becomes the owner', () async {
    final events = StreamController<Map<String, Object?>>();
    final t = _FakeTransport(
      {
        'log.retention': {'days': 7, 'changed': true},
        'boot.connect': {'enabled': false, 'changed': false},
      },
      eventStreams: [events.stream],
    );
    final log = AppLog();
    final b = PipeVpnBridge(log: log, transport: t);
    final settings = ServiceSettings(
      checksWhileAsleep: false,
      logRetentionDays: 7,
      blockNotice: false,
      blockChecks: true,
      alwaysOnPause: true,
      connectOnBoot: false,
    );
    await b.setServiceSettings(settings);
    expect(t.params['log.retention'], {'days': 7});
    // «Подключать VPN при включении компьютера» (W3) — тем же путём (boot.connect).
    expect(t.params['boot.connect'], {'enabled': false});
    final text = [for (final e in log.entries) e.message].join('\n');
    expect(text, contains('do not apply to the windows service'));
    expect(text, contains('vpn service log keeps lines for 7 day(s)'));
    // Другой пользователь Windows — владелец: срок не отправляется.
    final sub = b.statusEvents().listen((_) {});
    events.add({
      'event': 'status',
      'data': {..._status, 'owner': 'other'},
    });
    await pumpEventQueue();
    t.calls.clear();
    await b.setServiceSettings(settings);
    expect(t.calls, isNot(contains('log.retention')));
    expect(t.calls, isNot(contains('boot.connect')));
    // Этот пользователь стал владельцем (вход) — срок уходит службе снова.
    events.add({
      'event': 'status',
      'data': {..._status, 'owner': 'self'},
    });
    await pumpEventQueue();
    expect(t.calls, contains('log.retention'));
    expect(t.calls, contains('boot.connect'));
    unawaited(sub.cancel());
    // Ответ не той формы — ipc_frame_invalid.
    final bad = PipeVpnBridge(
      log: AppLog(),
      transport: _FakeTransport({
        'log.retention': {'days': '7'},
      }),
    );
    await expectLater(
      bad.setServiceSettings(settings),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'ipc_frame_invalid',
        ),
      ),
    );
  });

  test('bridge: the start feed signed by the panel goes to the service as is (feed.start)', () async {
    final feed = utf8.encode('{"schema_version":1,"note":"Алматы \\u003c"}');
    final t = _FakeTransport({
      'feed.start': {
        'body': base64.encode(feed),
        'fetched_at_ms': 1700000000000,
        'from_cache': false,
      },
    });
    final b = PipeVpnBridge(log: AppLog(), transport: t);
    final st = await b.handStartFeed(
      Uint8List.fromList(feed),
      expires: 1793000000,
      signature: 'c2ln',
    );
    expect(st.body, feed);
    expect(t.params['feed.start'], {
      'feed': base64.encode(feed),
      'expires': 1793000000,
      'sig': 'c2ln',
    });
    expect(
      (_def('feedStartParams')['properties'] as Map<String, Object?>).keys
          .toSet(),
      t.params['feed.start']!.keys.toSet(),
    );
    // Лента больше предела службы — отказ start_feed_invalid до отправки: служба запроса не видит.
    t.params.remove('feed.start');
    await expectLater(
      b.handStartFeed(
        Uint8List(ipcMaxStartFeedBytes + 1),
        expires: 1793000000,
        signature: 'c2ln',
      ),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'start_feed_invalid',
        ),
      ),
    );
    expect(t.params.containsKey('feed.start'), isFalse);
    expect(
      (_def('logRetentionParams')['properties'] as Map<String, Object?>).keys
          .toSet(),
      {'days'},
    );
    // Варианты срока у службы — те же, что у локальной настройки (local_settings.dart).
    expect(
      _enumOf('logRetentionParams', 'days').toSet(),
      localSettingSpecs
          .firstWhere((x) => x.key == logRetentionDaysKey)
          .options
          .toSet(),
    );
  });

  test('bridge: feed for the screens, service log and device id come from the service', () async {
    final feed = utf8.encode('{"schema":"native-v1"}');
    final t = _FakeTransport({
      'feed.refresh': {
        'body': base64.encode(feed),
        'etag': '"e1"',
        'fetched_at_ms': 1700000000000,
        'from_cache': false,
      },
      'feed.state': {
        'body': base64.encode(feed),
        'etag': '"e1"',
        'from_cache': true,
        'error_code': 'http_503',
      },
      'log.read': {
        'lines': ['2026-11-01T10:00:00.000Z info  service started'],
      },
      'device.id': {
        'device_id': 'win-0123456789abcdef0123456789abcdef',
        'model': 'LENOVO 20XW',
      },
    });
    final log = AppLog();
    final b = PipeVpnBridge(log: log, transport: t);
    final r = await b.refreshFeed();
    expect(r.body, feed);
    expect(r.etag, '"e1"');
    expect(r.fetchedAtMillis, 1700000000000);
    expect(r.fromCache, isFalse);
    expect(r.errorCode, isNull);
    expect(r.viaReserve, isFalse);
    // Служба ждёт панель до 20 с: у вызова свой срок, больше обычного.
    expect(t.timeouts['feed.refresh'], PipeVpnBridge.feedRefreshTimeout);
    final st = await b.feedState();
    expect(st.fromCache, isTrue);
    expect(st.errorCode, 'http_503');
    expect(await b.serviceLog(0), [
      '2026-11-01T10:00:00.000Z info  service started',
    ]);
    expect([
      for (final e in log.entries) e.message,
    ], contains(contains('the service applies log_retention_days itself')));
    final id = await b.deviceIdentity();
    expect(id.deviceId, 'win-0123456789abcdef0123456789abcdef');
    expect(id.model, 'LENOVO 20XW');
    // Ответ не той формы — ipc_frame_invalid.
    final bad = PipeVpnBridge(
      log: AppLog(),
      transport: _FakeTransport({
        'feed.state': {'body': 7, 'from_cache': false},
        'device.id': {'device_id': ''},
      }),
    );
    for (final f in [bad.feedState, bad.deviceIdentity]) {
      await expectLater(
        f(),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'ipc_frame_invalid',
          ),
        ),
      );
    }
  });

  test(
    'controller on windows: device owner and a new feed by feed_rev',
    () async {
      final events = StreamController<Map<String, Object?>>();
      final feed = utf8.encode('{"schema":"native-v1"}');
      final t = _FakeTransport(
        {
          'status': {..._status, 'owner': 'self', 'feed_rev': 1},
          'feed.state': {
            'body': base64.encode(feed),
            'etag': '"e2"',
            'from_cache': false,
          },
        },
        eventStreams: [events.stream],
      );
      final log = AppLog();
      final c = VpnController(
        PipeVpnBridge(log: log, transport: t, eventsRetry: Duration.zero),
        log,
      );
      addTearDown(c.dispose);
      await c.start();
      expect(c.owner.value, VpnOwner.self);
      expect(c.feed.value.etag, '"e2"');
      t.calls.clear();
      // Тот же номер ленты — не перечитывается; новый — перечитывается и приходит экранам.
      events.add({
        'event': 'status',
        'data': {..._status, 'owner': 'self', 'feed_rev': 1},
      });
      await pumpEventQueue();
      expect(t.calls, isEmpty);
      events.add({
        'event': 'status',
        'data': {..._status, 'owner': 'self', 'feed_rev': 2},
      });
      await pumpEventQueue();
      expect(t.calls, ['feed.state']);
      expect(c.feed.value.body, feed);
      // Другой пользователь Windows настроил VPN: владелец — other, ленту он не получает.
      events.add({
        'event': 'status',
        'data': {..._status, 'owner': 'other', 'feed_rev': 3},
      });
      await pumpEventQueue();
      expect(c.owner.value, VpnOwner.other);
      expect(t.calls, ['feed.state']);
      // Канал событий оборвался — владелец снова неизвестен.
      await events.close();
      await pumpEventQueue();
      expect(c.owner.value, VpnOwner.unknown);
    },
  );

  test('windows platform: device identity from the service, android screens refused with a code', () async {
    final log = AppLog();
    final ok = WindowsPlatform(
      log,
      PipeVpnBridge(
        log: log,
        transport: _FakeTransport({
          'device.id': {
            'device_id': 'win-0123456789abcdef0123456789abcdef',
            'model': 'Windows PC',
          },
        }),
      ),
    );
    expect(ok.features, same(PlatformFeatures.windows));
    expect(ok.features.appLinks, isFalse);
    final id = await ok.identity();
    expect(id.deviceId, 'win-0123456789abcdef0123456789abcdef');
    expect(await ok.takeLaunchLink(), isNull);
    expect(await ok.appIcon('org.telegram.messenger', 48), isNull);
    for (final f in <Future<Object?> Function()>[
      ok.installedApps,
      ok.batteryStatus,
      ok.openVpnSettings,
      ok.privateDns,
      () => ok.lanProbe(const [80], 100),
    ]) {
      await expectLater(
        f(),
        throwsA(
          isA<PlatformCommandError>().having(
            (e) => e.code,
            'code',
            'not_supported_on_windows',
          ),
        ),
      );
    }
    // Другой пользователь Windows — идентификатора компьютера нет, код службы сохраняется.
    final other = WindowsPlatform(
      log,
      PipeVpnBridge(
        log: log,
        transport: _FakeTransport(
          const {},
          error: IpcError('vpn_not_owner', 'another windows user'),
        ),
      ),
    );
    await expectLater(
      other.identity(),
      throwsA(
        isA<PlatformCommandError>().having(
          (e) => e.code,
          'code',
          'vpn_not_owner',
        ),
      ),
    );
  });

  // Названия стран — ICU Windows (icu.dll), без сети: только на Windows (CI windows.yml).
  test('windows: country names from the ICU of Windows', () async {
    final ru = await windowsCountryNames(['FI', 'DE', 'XX', 'fi'], 'ru');
    expect(ru['FI'], 'Финляндия');
    expect(ru['DE'], 'Германия');
    expect(ru.containsKey('XX'), isFalse);
    expect(ru.containsKey('fi'), isFalse);
    final en = await windowsCountryNames(['US'], 'en');
    expect(en['US'], 'United States');
  }, skip: Platform.isWindows ? false : 'Windows only (CI windows.yml)');

  // Настоящий канал Windows: функции kernel32 и advapi32 загружаются, SCM отвечает. Без службы — она не установлена
  // (vpn_service_unavailable); в CI со службой (TAYRA_WINDOWS_SERVICE_E2E=1) служба отказывает тесту:
  // flutter_tester.exe — не Tayra.exe из её папки (ipc_client_rejected), то есть канал, PID сервера, hello и проверка
  // клиента прошли по-настоящему.
  test('windows: real pipe call', () async {
    final e2e = Platform.environment['TAYRA_WINDOWS_SERVICE_E2E'] == '1';
    final t = WindowsPipeTransport(
      build: 'test',
      timeout: const Duration(seconds: 15),
    );
    try {
      await t.call('status', null);
      fail('the service accepted flutter_tester.exe');
    } on IpcError catch (e) {
      printOnFailure('$e');
      expect(e.code, e2e ? 'ipc_client_rejected' : 'vpn_service_unavailable');
      if (!e2e) expect(e.message, contains('not installed'));
    }
  }, skip: Platform.isWindows ? false : 'Windows only (CI windows.yml)');
}
