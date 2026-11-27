import 'dart:convert';
import 'dart:typed_data';

/// Протокол канала интерфейса Windows со службой TayraVpn (contract/ipc/README.md, схема
/// contract/ipc/ipc-v1.schema.json; сервер — core/winsvc). Чистый Dart без вызовов Windows: его тесты идут на любой ОС
/// (test/windows_pipe_test.dart сверяет константы со схемой).

/// Версия протокола; другая у службы — `ipc_version_mismatch`.
const ipcProtocolVersion = 1;

/// Предел тела кадра службы (ответ, событие) — 16 МиБ: самые большие — журнал службы (`log.read`) и лента.
const ipcMaxFrame = 16 << 20;

/// Предел первого кадра (`hello`) — 4 КиБ: служба читает его тело только после проверки клиента.
const ipcMaxHelloFrame = 4 << 10;

/// Предел запроса после `hello` — 16 КиБ, кроме методов из [ipcMaxRequestFrameByMethod].
const ipcMaxRequestFrame = 16 << 10;

/// Свои пределы запроса: `feed.start` несёт ленту до [ipcMaxStartFeedBytes] в base64 с подписью — 2 МиБ.
const ipcMaxRequestFrameByMethod = {'feed.start': 2 << 20};

/// Предел стартовой ленты `feed.start` после декодирования base64 — 1 МиБ (`MaxStartFeedBytes` службы,
/// `x-max-start-feed-bytes`): лента упаковки бота — несколько КиБ (одно сообщение Telegram), 40 нод × 10 входов —
/// 182 КБ.
const ipcMaxStartFeedBytes = 1 << 20;

/// Сколько памяти служба держит под тела запросов всех соединений вместе — 4 МиБ (`RequestBudget`).
const ipcRequestBudget = 4 << 20;

/// Предел запроса метода [method] (как `MaxRequestFrameFor` службы).
int ipcRequestLimit(String method) => method == 'hello'
    ? ipcMaxHelloFrame
    : ipcMaxRequestFrameByMethod[method] ?? ipcMaxRequestFrame;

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
  'boot.connect',
  // Обновление (W4): проверку, загрузку и запуск установщика делает служба (core/winsvc/update.go).
  'update.check',
  'update.install',
  'update.cancel',
  'update.state',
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
  // Обновление службой (W4; docs/05-errors.md, «Обновления Windows»).
  'update_off',
  'update_busy',
  'update_not_available',
  'update_list_unavailable',
  'update_list_invalid',
  'update_list_signature_invalid',
  'update_list_wrong_app',
  'update_list_expired',
  'update_list_rollback',
  'update_download_failed',
  'update_storage_failed',
  'update_size_mismatch',
  'update_hash_mismatch',
  'update_signature_invalid',
  'update_installer_failed',
];

/// Коды интерфейса Windows (docs/05-errors.md, «Служба Windows»).
abstract final class WindowsCodes {
  /// Команды службы Android, которых у службы Windows нет: отказ явный, без обращения к службе.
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

/// Кадр запроса: длина тела 4 байта (uint32 little-endian), затем UTF-8 JSON. Больше предела метода
/// ([ipcRequestLimit]) — [IpcError] `ipc_frame_too_large` здесь, до отправки: служба такой кадр всё равно не примет.
Uint8List encodeFrame(Map<String, Object?> message) {
  final body = utf8.encode(jsonEncode(message));
  final method = message['method'];
  final name = method is String ? method : '';
  final limit = ipcRequestLimit(name);
  if (body.isEmpty || body.length > limit) {
    throw IpcError(
      'ipc_frame_too_large',
      'request $name of ${body.length} bytes (limit $limit)',
    );
  }
  final out = Uint8List(4 + body.length);
  ByteData.sublistView(out).setUint32(0, body.length, Endian.little);
  out.setRange(4, out.length, body);
  return out;
}

/// Параметры `feed.start`: лента как есть (base64), срок упаковки и подпись панели. Лента больше
/// [ipcMaxStartFeedBytes] — [IpcError] `start_feed_invalid` здесь, до кодирования и отправки: служба её всё равно не
/// примет, а урезать подписанную ленту нельзя (подпись — над всеми байтами).
Map<String, Object?> feedStartParams(
  Uint8List feed, {
  required int expires,
  required String signature,
}) {
  if (feed.length > ipcMaxStartFeedBytes) {
    throw IpcError(
      'start_feed_invalid',
      'the start feed is ${feed.length} bytes, limit $ipcMaxStartFeedBytes',
    );
  }
  return {'feed': base64.encode(feed), 'expires': expires, 'sig': signature};
}

/// Длина тела по заголовку кадра службы; 0 или больше [ipcMaxFrame] — [IpcError] `ipc_frame_too_large`.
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
