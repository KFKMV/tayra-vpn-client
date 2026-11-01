import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/windows/ipc.dart';
import 'package:tayra_vpn/src/platform/windows/pipe_vpn_bridge.dart';
import 'package:tayra_vpn/src/platform/windows/win32_pipe.dart';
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

/// Заглушка транспорта: ответы по методу или отказ.
class _FakeTransport implements PipeTransport {
  _FakeTransport(this.results, {this.error});

  final Map<String, Object?> results;
  final IpcError? error;
  final calls = <String>[];

  @override
  Future<PipeCallResult> call(
    String method,
    Map<String, Object?>? params,
  ) async {
    calls.add(method);
    if (error != null) throw error!;
    return PipeCallResult({
      'protocol': 1,
      'build': '0.1.20+21',
      'core': '0.2.0',
      'signed': false,
    }, results[method]);
  }
}

final _status = {
  'state': 'disconnected',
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
      'connect': b.connect,
      'disconnect': b.disconnect,
      'feedState': b.feedState,
      'refreshFeed': b.refreshFeed,
      'clearFeedSource': b.clearFeedSource,
      'probeAll': b.probeAll,
      'revert': b.revert,
      'switchLog': b.switchLog,
      'serviceLog': () => b.serviceLog(7),
      'wgPublicKey': () => b.wgPublicKey(false),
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
    'controller on windows: connect is refused with not_supported_on_windows',
    () async {
      final c = VpnController(
        PipeVpnBridge(
          log: AppLog(),
          transport: _FakeTransport({'status': _status}),
        ),
        AppLog(),
      );
      addTearDown(c.dispose);
      await expectLater(
        c.connect(),
        throwsA(
          isA<VpnCommandError>().having(
            (e) => e.code,
            'code',
            'not_supported_on_windows',
          ),
        ),
      );
      expect((await c.engines()).length, 2);
    },
  );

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
