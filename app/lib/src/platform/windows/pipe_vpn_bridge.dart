import 'package:flutter/services.dart';

import '../../log.dart';
import '../../vpn/vpn_controller.dart';
import 'ipc.dart';
import 'win32_pipe.dart';

/// [VpnBridge] Windows: служба TayraVpn через именованный канал (docs/08-windows-architecture.md, «Канал»). В W0 у
/// службы есть только `hello` и `status`: состояние «не подключено» и VPN-движки сборки. Остальные команды —
/// [PlatformException] с кодом `not_supported_on_windows` без обращения к службе (W1–W4 в плане); так отказ виден в
/// журнале и на экране, а не теряется.
///
/// Ошибки — [PlatformException] с кодом, как у моста Pigeon на Android: [VpnController] разбирает их одинаково.
class PipeVpnBridge implements VpnBridge {
  PipeVpnBridge({required this.log, required this.transport});

  /// Мост службы этого компьютера: канал [ipcCmdPipe], сборка интерфейса [build] — в hello.
  factory PipeVpnBridge.windows({required AppLog log, required String build}) =>
      PipeVpnBridge(
        log: log,
        transport: WindowsPipeTransport(build: build),
      );

  final AppLog log;

  /// Канал службы (на Windows — [WindowsPipeTransport]; в тестах — заглушка).
  final PipeTransport transport;
  String? _serviceBuild;

  Future<Object?> _call(String method) async {
    final PipeCallResult r;
    try {
      r = await transport.call(method, null);
    } on IpcError catch (e) {
      throw PlatformException(code: e.code, message: e.message);
    }
    final build = '${r.hello['build']}';
    if (build != _serviceBuild) {
      _serviceBuild = build;
      log.info(
        'vpn service: build $build, core ${r.hello['core']}, ipc protocol ${r.hello['protocol']}, '
        'signed ${r.hello['signed']}',
      );
    }
    return r.result;
  }

  Future<Map<String, Object?>> _status() async {
    final r = await _call('status');
    if (r is! Map<String, Object?>) {
      throw PlatformException(
        code: 'ipc_frame_invalid',
        message: 'status result is not an object',
      );
    }
    return r;
  }

  /// Отказ команды, которой у службы ещё нет: ошибка будущего (как у моста Pigeon), а не исключение при вызове.
  static Future<T> _unsupported<T>(String what) => Future.error(
    PlatformException(
      code: WindowsCodes.notSupported,
      message:
          '$what is not available in the Windows version yet (docs/08-windows-architecture.md)',
    ),
  );

  /// Разрешения VPN, как у Android (`VpnService.prepare`), у Windows нет: туннель поднимает служба, установленная
  /// администратором. Это не подстановка, а отсутствие шага: ответ «разрешено» и «запрос не нужен».
  @override
  Future<bool> requestPermission() async => true;

  @override
  Future<bool> vpnPermissionNeeded() async => false;

  @override
  Future<VpnStatus> status() async {
    final s = await _status();
    final state = switch (s['state']) {
      'disconnected' => VpnStateKind.disconnected,
      final other => throw PlatformException(
        code: 'ipc_frame_invalid',
        message: 'unknown service state $other',
      ),
    };
    return VpnStatus(
      state: state,
      action: ManualAction.none,
      serviceBound: true,
      variants: const [],
      protocolPinned: false,
      placePinned: false,
      revertible: false,
      handedOver: false,
    );
  }

  @override
  Future<List<VpnEngine>> engines() async {
    final list = (await _status())['engines'];
    if (list is! List<Object?>) {
      throw PlatformException(
        code: 'ipc_frame_invalid',
        message: 'status has no engines list',
      );
    }
    return [
      for (final e in list)
        if (e case {
          'name': final String name,
          'version': final String version,
          'built': final bool built,
        })
          VpnEngine(name: name, version: version, built: built)
        else
          throw PlatformException(
            code: 'ipc_frame_invalid',
            message: 'engine entry is not {name, version, built}',
          ),
    ];
  }

  @override
  Future<void> setFeedSource(FeedSource source) =>
      _unsupported('setFeedSource');

  @override
  Future<void> clearFeedSource() => _unsupported('clearFeedSource');

  @override
  Future<FeedState> refreshFeed() => _unsupported('refreshFeed');

  @override
  Future<FeedState> feedState() => _unsupported('feedState');

  @override
  Future<FeedState> handFeed(Uint8List body, String? etag) =>
      _unsupported('handFeed');

  @override
  Future<void> recordConnectFailure(String code) =>
      _unsupported('recordConnectFailure');

  @override
  Future<void> connect() => _unsupported('connect');

  @override
  Future<void> disconnect() => _unsupported('disconnect');

  @override
  Future<void> probeAll() => _unsupported('probeAll');

  @override
  Future<void> revert() => _unsupported('revert');

  @override
  Future<List<VpnSwitch>> switchLog() => _unsupported('switchLog');

  @override
  Future<List<String>> serviceLog(int retentionDays) =>
      _unsupported('serviceLog');

  @override
  Future<String> wgPublicKey(bool rotate) => _unsupported('wgPublicKey');

  @override
  Future<void> setServiceSettings(ServiceSettings settings) =>
      _unsupported('setServiceSettings');

  @override
  Future<List<VpnBlockReport>> blockReports() => _unsupported('blockReports');

  @override
  Future<void> ackBlockReports(List<String> reportIds) =>
      _unsupported('ackBlockReports');

  @override
  Future<LeakProtection> leakProtection() => _unsupported('leakProtection');
}
