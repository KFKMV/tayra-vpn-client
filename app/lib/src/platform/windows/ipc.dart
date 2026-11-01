import 'dart:convert';
import 'dart:typed_data';

/// Протокол канала интерфейса Windows со службой TayraVpn (contract/ipc/README.md, схема
/// contract/ipc/ipc-v1.schema.json; сервер — core/winsvc). Чистый Dart без вызовов Windows: его тесты идут на любой ОС
/// (test/windows_pipe_test.dart сверяет константы со схемой).

/// Версия протокола; другая у службы — `ipc_version_mismatch`.
const ipcProtocolVersion = 1;

/// Предел тела кадра — 16 МиБ.
const ipcMaxFrame = 16 << 20;

/// Канал команд (запрос — ответ).
const ipcCmdPipe = r'\\.\pipe\TayraVpn\cmd';

/// Канал событий службы: после hello — состояние, затем каждое изменение (PipeVpnBridge.statusEvents).
const ipcEventsPipe = r'\\.\pipe\TayraVpn\events';

/// Имя службы в SCM: по нему интерфейс узнаёт PID настоящей службы.
const ipcServiceName = 'TayraVpn';

/// Методы протокола 1 (contract/ipc/README.md, «Методы протокола 1»).
const ipcMethods = [
  'hello',
  'status',
  'connect',
  'disconnect',
  'device.set',
  'device.clear',
  'wg.key',
  'device.id',
  'feed.state',
  'feed.refresh',
  'log.read',
  'log.retention',
  'feed.start',
];

/// События протокола 1.
const ipcEvents = ['status'];

/// Коды ошибок канала от службы (docs/05-errors.md, «Служба Windows»).
const ipcErrorCodes = [
  'ipc_version_mismatch',
  'ipc_client_rejected',
  'ipc_hello_required',
  'ipc_method_unknown',
  'ipc_frame_invalid',
  'ipc_frame_too_large',
  'internal_error',
  'vpn_not_owner',
  'start_feed_off',
  'start_feed_invalid',
  'start_feed_signature_invalid',
  'start_feed_expired',
];

/// Коды интерфейса Windows (docs/05-errors.md, «Служба Windows»).
abstract final class WindowsCodes {
  /// Команды службы, которой на Windows ещё нет (W2–W4): отказ явный, без обращения к службе.
  static const notSupported = 'not_supported_on_windows';

  /// Сервер канала — не процесс службы TayraVpn из SCM (GetNamedPipeServerProcessId ≠ PID службы).
  static const serviceSpoofed = 'vpn_service_spoofed';

  /// Служба не установлена, не запущена или канал не открылся.
  static const serviceUnavailable = 'vpn_service_unavailable';

  /// VPN этого компьютера настроил другой пользователь Windows (владелец устройства у службы): этому пользователю —
  /// только состояние.
  static const notOwner = 'vpn_not_owner';
}

/// Отказ канала: код (службы или интерфейса) и английский текст для журнала.
class IpcError implements Exception {
  IpcError(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'IpcError($code): $message';
}

/// Кадр: длина тела 4 байта (uint32 little-endian), затем UTF-8 JSON.
Uint8List encodeFrame(Map<String, Object?> message) {
  final body = utf8.encode(jsonEncode(message));
  if (body.isEmpty || body.length > ipcMaxFrame) {
    throw IpcError(
      'ipc_frame_too_large',
      'frame of ${body.length} bytes (limit $ipcMaxFrame)',
    );
  }
  final out = Uint8List(4 + body.length);
  ByteData.sublistView(out).setUint32(0, body.length, Endian.little);
  out.setRange(4, out.length, body);
  return out;
}

/// Длина тела по заголовку кадра; 0 или больше предела — [IpcError] `ipc_frame_too_large`.
int frameLength(Uint8List header) {
  final n = ByteData.sublistView(header, 0, 4).getUint32(0, Endian.little);
  if (n == 0 || n > ipcMaxFrame) {
    throw IpcError(
      'ipc_frame_too_large',
      'frame of $n bytes (limit $ipcMaxFrame)',
    );
  }
  return n;
}

/// Запрос `{id, method, params}`.
Map<String, Object?> ipcRequest(
  int id,
  String method, [
  Map<String, Object?>? params,
]) => {'id': id, 'method': method, 'params': ?params};

/// hello интерфейса: версия протокола и сборка приложения.
Map<String, Object?> helloRequest(int id, String build) =>
    ipcRequest(id, 'hello', {'protocol': ipcProtocolVersion, 'build': build});

/// Результат ответа на запрос [id] или [IpcError] с кодом службы. Ответ не той формы (не тот id, нет ни result, ни
/// error) — `ipc_frame_invalid`.
Object? responseResult(Uint8List body, int id) {
  final Object? decoded;
  try {
    decoded = jsonDecode(utf8.decode(body));
  } on FormatException catch (e) {
    throw IpcError('ipc_frame_invalid', 'response is not json: ${e.message}');
  }
  if (decoded is! Map<String, Object?>) {
    throw IpcError('ipc_frame_invalid', 'response is not an object');
  }
  final err = decoded['error'];
  if (err is Map<String, Object?>) {
    final code = err['code'];
    final message = err['message'];
    // Отказ проверки клиента служба шлёт ещё до hello (id запроса может не совпасть, если кадр не разобрался) —
    // код важнее id.
    if (code is String && code.isNotEmpty) {
      throw IpcError(code, message is String ? message : '');
    }
    throw IpcError('ipc_frame_invalid', 'error without a code');
  }
  if (decoded['id'] != id) {
    throw IpcError(
      'ipc_frame_invalid',
      'response id ${decoded['id']}, request id $id',
    );
  }
  if (!decoded.containsKey('result')) {
    throw IpcError(
      'ipc_frame_invalid',
      'response has neither result nor error',
    );
  }
  return decoded['result'];
}
