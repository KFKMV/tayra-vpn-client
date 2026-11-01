import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io' show sleep;
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'ipc.dart';

/// Транспорт канала: одно соединение на вызов — подключиться, hello, запрос, ответ, закрыть. Ошибка — [IpcError].
abstract interface class PipeTransport {
  /// [timeout] — срок этого вызова вместо обычного (feed.refresh: служба ждёт панель до 20 с).
  Future<PipeCallResult> call(
    String method,
    Map<String, Object?>? params, {
    Duration? timeout,
  });

  /// События службы по каналу events (`{event, data}`): одно соединение, пока подписка жива. Разрыв — ошибка [IpcError]
  /// и конец потока; переподключается вызывающий (PipeVpnBridge.statusEvents).
  Stream<Map<String, Object?>> events();
}

/// Ответ вызова: ответ hello (сборка и версия службы — для журнала) и результат метода.
class PipeCallResult {
  PipeCallResult(this.hello, this.result);

  final Map<String, Object?> hello;
  final Object? result;
}

/// Транспорт Windows: kernel32 и advapi32 через `dart:ffi`, вызов — в отдельном изоляте ([Isolate.run]): чтение канала
/// блокирует поток, а поток интерфейса ждать не должен. Срок вызова [timeout] соблюдается внутри изолята (чтение — по
/// готовым байтам, PeekNamedPipe), так что изолят не повисает на службе, которая не отвечает.
class WindowsPipeTransport implements PipeTransport {
  WindowsPipeTransport({
    required this.build,
    this.pipe = ipcCmdPipe,
    this.service = ipcServiceName,
    this.timeout = const Duration(seconds: 10),
  });

  /// Сборка интерфейса для hello («0.1.20+21»).
  final String build;
  final String pipe;
  final String service;
  final Duration timeout;

  @override
  Future<PipeCallResult> call(
    String method,
    Map<String, Object?>? params, {
    Duration? timeout,
  }) async {
    final args = _CallArgs(
      pipe,
      service,
      build,
      method,
      params,
      (timeout ?? this.timeout).inMilliseconds,
    );
    final out = await Isolate.run(() => _callSync(args));
    if (out.errorCode != null) {
      throw IpcError(out.errorCode!, out.errorMessage!);
    }
    return PipeCallResult(out.hello!, out.result);
  }

  @override
  Stream<Map<String, Object?>> events() => _windowsEvents(_eventsArgs());
}

extension on WindowsPipeTransport {
  _CallArgs _eventsArgs() => _CallArgs(
    ipcEventsPipe,
    service,
    build,
    '',
    null,
    timeout.inMilliseconds,
  );
}

/// События — в долгом изоляте ([Isolate.spawn]): он открывает канал events с той же проверкой службы, шлёт hello и
/// читает кадры, пока поток не отменят (изолят убивается) или служба не закроет канал (сообщение-ошибка и конец).
Stream<Map<String, Object?>> _windowsEvents(_CallArgs args) {
  late final StreamController<Map<String, Object?>> c;
  Isolate? iso;
  final port = ReceivePort();
  c = StreamController<Map<String, Object?>>(
    onListen: () async {
      port.listen((m) {
        switch (m) {
          case final Map<String, Object?> event:
            c.add(event);
          case _EventsEnd(:final code, :final message):
            c.addError(IpcError(code, message));
            port.close();
            unawaited(c.close());
        }
      });
      try {
        iso = await Isolate.spawn(_eventsMain, (port.sendPort, args));
      } on Object catch (e) {
        c.addError(
          IpcError(WindowsCodes.serviceUnavailable, 'events isolate: $e'),
        );
        port.close();
        unawaited(c.close());
      }
    },
    onCancel: () {
      iso?.kill(priority: Isolate.immediate);
      port.close();
    },
  );
  return c.stream;
}

/// Конец потока событий: код и текст для журнала.
class _EventsEnd {
  _EventsEnd(this.code, this.message);

  final String code;
  final String message;
}

void _eventsMain((SendPort, _CallArgs) m) {
  final (out, a) = m;
  try {
    final w = _Win32();
    final h = _open(w, a);
    try {
      final hello = DateTime.now().add(Duration(milliseconds: a.timeoutMs));
      _writeFrame(w, h, encodeFrame(helloRequest(1, a.build)), hello);
      responseResult(_readFrame(w, h, hello), 1);
      // Дальше — без срока: событие приходит, когда служба его шлёт; простой — опрос готовых байт раз в 50 мс.
      final never = DateTime(9999);
      while (true) {
        final body = _readFrame(w, h, never, step: 50);
        final Object? e;
        try {
          e = jsonDecode(utf8.decode(body));
        } on FormatException catch (x) {
          throw IpcError(
            'ipc_frame_invalid',
            'event is not json: ${x.message}',
          );
        }
        if (e is! Map<String, Object?> || e['event'] is! String) {
          throw IpcError('ipc_frame_invalid', 'event is not {event, data}');
        }
        out.send(e);
      }
    } finally {
      w.closeHandle(h);
    }
  } on IpcError catch (e) {
    out.send(_EventsEnd(e.code, e.message));
  } on Object catch (e) {
    out.send(_EventsEnd(WindowsCodes.serviceUnavailable, 'events failed: $e'));
  }
}

class _CallArgs {
  _CallArgs(
    this.pipe,
    this.service,
    this.build,
    this.method,
    this.params,
    this.timeoutMs,
  );

  final String pipe;
  final String service;
  final String build;
  final String method;
  final Map<String, Object?>? params;
  final int timeoutMs;
}

class _CallOut {
  _CallOut.ok(this.hello, this.result) : errorCode = null, errorMessage = null;
  _CallOut.error(IpcError e)
    : hello = null,
      result = null,
      errorCode = e.code,
      errorMessage = e.message;

  final Map<String, Object?>? hello;
  final Object? result;
  final String? errorCode;
  final String? errorMessage;
}

// Константы Win32 (winnt.h, winbase.h, winsvc.h, winerror.h).
const _genericRead = 0x80000000;
// FILE_WRITE_DATA, а не GENERIC_WRITE: в GENERIC_WRITE есть FILE_CREATE_PIPE_INSTANCE, а его ACL канала обычному
// пользователю не даёт (core/winsvc PipeSDDL) — с ним открыть канал нельзя.
const _fileWriteData = 0x2;
const _openExisting = 3;
// Служба узнаёт клиента (пользователь, сессия), но действовать от его имени не может: уровень «идентификация».
const _securitySqosPresent = 0x00100000;
const _securityIdentification = 0x00010000;
const _invalidHandle = -1;
const _errorFileNotFound = 2;
const _errorAccessDenied = 5;
const _errorBrokenPipe = 109;
const _errorPipeBusy = 231;
const _errorServiceDoesNotExist = 1060;
const _scManagerConnect = 0x1;
const _serviceQueryStatus = 0x4;
const _scStatusProcessInfo = 0;
const _serviceRunning = 4;
// SERVICE_STATUS_PROCESS: 9 полей DWORD; dwCurrentState — второе, dwProcessId — восьмое.
const _statusProcessSize = 36;
const _stateOffset = 4;
const _pidOffset = 28;

typedef _CreateFileC = IntPtr Function(
  Pointer<Utf16>,
  Uint32,
  Uint32,
  Pointer<Void>,
  Uint32,
  Uint32,
  IntPtr,
);
typedef _CreateFileD = int Function(
  Pointer<Utf16>,
  int,
  int,
  Pointer<Void>,
  int,
  int,
  int,
);
typedef _RwC = Int32 Function(
  IntPtr,
  Pointer<Uint8>,
  Uint32,
  Pointer<Uint32>,
  Pointer<Void>,
);
typedef _RwD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint32>,
  Pointer<Void>,
);
typedef _PeekC = Int32 Function(
  IntPtr,
  Pointer<Void>,
  Uint32,
  Pointer<Uint32>,
  Pointer<Uint32>,
  Pointer<Uint32>,
);
typedef _PeekD = int Function(
  int,
  Pointer<Void>,
  int,
  Pointer<Uint32>,
  Pointer<Uint32>,
  Pointer<Uint32>,
);
typedef _HandleC = Int32 Function(IntPtr);
typedef _HandleD = int Function(int);
typedef _PidC = Int32 Function(IntPtr, Pointer<Uint32>);
typedef _PidD = int Function(int, Pointer<Uint32>);
typedef _WaitPipeC = Int32 Function(Pointer<Utf16>, Uint32);
typedef _WaitPipeD = int Function(Pointer<Utf16>, int);
typedef _LastErrorC = Uint32 Function();
typedef _LastErrorD = int Function();
typedef _OpenScmC = IntPtr Function(Pointer<Utf16>, Pointer<Utf16>, Uint32);
typedef _OpenScmD = int Function(Pointer<Utf16>, Pointer<Utf16>, int);
typedef _OpenSvcC = IntPtr Function(IntPtr, Pointer<Utf16>, Uint32);
typedef _OpenSvcD = int Function(int, Pointer<Utf16>, int);
typedef _QueryC = Int32 Function(
  IntPtr,
  Int32,
  Pointer<Uint8>,
  Uint32,
  Pointer<Uint32>,
);
typedef _QueryD = int Function(int, int, Pointer<Uint8>, int, Pointer<Uint32>);

/// Функции Windows; загружаются в изоляте вызова при первом обращении.
class _Win32 {
  _Win32() {
    final k = DynamicLibrary.open('kernel32.dll');
    final a = DynamicLibrary.open('advapi32.dll');
    createFile = k.lookupFunction<_CreateFileC, _CreateFileD>('CreateFileW');
    readFile = k.lookupFunction<_RwC, _RwD>('ReadFile');
    writeFile = k.lookupFunction<_RwC, _RwD>('WriteFile');
    peek = k.lookupFunction<_PeekC, _PeekD>('PeekNamedPipe');
    closeHandle = k.lookupFunction<_HandleC, _HandleD>('CloseHandle');
    serverPid = k.lookupFunction<_PidC, _PidD>('GetNamedPipeServerProcessId');
    waitPipe = k.lookupFunction<_WaitPipeC, _WaitPipeD>('WaitNamedPipeW');
    // GetLastError зовётся сразу после вызова, который отказал: между ними Dart других функций Windows не зовёт.
    lastError = k.lookupFunction<_LastErrorC, _LastErrorD>('GetLastError');
    openScm = a.lookupFunction<_OpenScmC, _OpenScmD>('OpenSCManagerW');
    openService = a.lookupFunction<_OpenSvcC, _OpenSvcD>('OpenServiceW');
    queryStatus = a.lookupFunction<_QueryC, _QueryD>('QueryServiceStatusEx');
    closeService = a.lookupFunction<_HandleC, _HandleD>('CloseServiceHandle');
  }

  late final _CreateFileD createFile;
  late final _RwD readFile;
  late final _RwD writeFile;
  late final _PeekD peek;
  late final _HandleD closeHandle;
  late final _PidD serverPid;
  late final _WaitPipeD waitPipe;
  late final _LastErrorD lastError;
  late final _OpenScmD openScm;
  late final _OpenSvcD openService;
  late final _QueryD queryStatus;
  late final _HandleD closeService;
}

_CallOut _callSync(_CallArgs a) {
  try {
    final w = _Win32();
    final deadline = DateTime.now().add(Duration(milliseconds: a.timeoutMs));
    final h = _open(w, a);
    try {
      _writeFrame(w, h, encodeFrame(helloRequest(1, a.build)), deadline);
      final hello = responseResult(_readFrame(w, h, deadline), 1);
      if (hello is! Map<String, Object?>) {
        throw IpcError('ipc_frame_invalid', 'hello result is not an object');
      }
      _writeFrame(
        w,
        h,
        encodeFrame(ipcRequest(2, a.method, a.params)),
        deadline,
      );
      return _CallOut.ok(hello, responseResult(_readFrame(w, h, deadline), 2));
    } finally {
      // Канал закрывается после вызова; ошибка закрытия ничего не меняет — ответ уже прочитан или отказ уже есть.
      w.closeHandle(h);
    }
  } on IpcError catch (e) {
    return _CallOut.error(e);
  } on Object catch (e) {
    // Сбой загрузки функций или FFI — тоже с кодом, а не необработанное исключение изолята.
    return _CallOut.error(
      IpcError(WindowsCodes.serviceUnavailable, 'pipe call failed: $e'),
    );
  }
}

/// PID службы из SCM, канал, сверка PID сервера канала с ним: другой процесс — [WindowsCodes.serviceSpoofed]. PID
/// службы спрашивается второй раз, если не совпал: служба могла перезапуститься между вопросом SCM и открытием канала.
int _open(_Win32 w, _CallArgs a) {
  final servicePid = _servicePid(w, a.service);
  final h = _openPipe(w, a.pipe);
  final pid = calloc<Uint32>();
  try {
    if (w.serverPid(h, pid) == 0) {
      throw IpcError(
        WindowsCodes.serviceUnavailable,
        'pipe server process id: error ${w.lastError()}',
      );
    }
    if (pid.value != servicePid) {
      final again = _servicePid(w, a.service);
      if (pid.value != again) {
        throw IpcError(
          WindowsCodes.serviceSpoofed,
          'pipe ${a.pipe} is served by process ${pid.value}, not by the $ipcServiceName service (process $again)',
        );
      }
    }
    return h;
  } on Object {
    // Канал не прошёл проверку — закрыть его здесь: вызывающий получает только проверенный дескриптор.
    w.closeHandle(h);
    rethrow;
  } finally {
    calloc.free(pid);
  }
}

int _servicePid(_Win32 w, String service) {
  final scm = w.openScm(nullptr, nullptr, _scManagerConnect);
  if (scm == 0) {
    throw IpcError(
      WindowsCodes.serviceUnavailable,
      'service manager: error ${w.lastError()}',
    );
  }
  final name = service.toNativeUtf16();
  final buf = calloc<Uint8>(_statusProcessSize);
  final need = calloc<Uint32>();
  try {
    final svc = w.openService(scm, name, _serviceQueryStatus);
    if (svc == 0) {
      final err = w.lastError();
      throw IpcError(
        WindowsCodes.serviceUnavailable,
        err == _errorServiceDoesNotExist
            ? 'service $service is not installed'
            : 'open service $service: error $err',
      );
    }
    try {
      if (w.queryStatus(
            svc,
            _scStatusProcessInfo,
            buf,
            _statusProcessSize,
            need,
          ) ==
          0) {
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          'query service $service: error ${w.lastError()}',
        );
      }
      final bytes = ByteData.sublistView(
        Uint8List.fromList(buf.asTypedList(_statusProcessSize)),
      );
      final state = bytes.getUint32(_stateOffset, Endian.little);
      final pid = bytes.getUint32(_pidOffset, Endian.little);
      if (state != _serviceRunning || pid == 0) {
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          'service $service is not running (state $state)',
        );
      }
      return pid;
    } finally {
      w.closeService(svc);
    }
  } finally {
    w.closeService(scm);
    calloc.free(name);
    calloc.free(buf);
    calloc.free(need);
  }
}

int _openPipe(_Win32 w, String pipe) {
  final name = pipe.toNativeUtf16();
  try {
    for (var attempt = 0; ; attempt++) {
      final h = w.createFile(
        name,
        _genericRead | _fileWriteData,
        0,
        nullptr,
        _openExisting,
        _securitySqosPresent | _securityIdentification,
        0,
      );
      if (h != _invalidHandle) return h;
      final err = w.lastError();
      // Все экземпляры канала заняты: подождать свободный (до 2 с) один раз.
      if (err == _errorPipeBusy &&
          attempt == 0 &&
          w.waitPipe(name, 2000) != 0) {
        continue;
      }
      throw IpcError(WindowsCodes.serviceUnavailable, switch (err) {
        _errorFileNotFound =>
          'pipe $pipe does not exist: the service does not listen',
        _errorAccessDenied => 'pipe $pipe: access denied',
        _errorPipeBusy => 'pipe $pipe is busy',
        _ => 'open pipe $pipe: error $err',
      });
    }
  } finally {
    calloc.free(name);
  }
}

void _writeFrame(_Win32 w, int h, Uint8List frame, DateTime deadline) {
  final buf = calloc<Uint8>(frame.length);
  final done = calloc<Uint32>();
  try {
    buf.asTypedList(frame.length).setAll(0, frame);
    var off = 0;
    while (off < frame.length) {
      if (DateTime.now().isAfter(deadline)) {
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          'write: no progress before the deadline',
        );
      }
      if (w.writeFile(h, buf + off, frame.length - off, done, nullptr) == 0) {
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          'write: error ${w.lastError()}',
        );
      }
      off += done.value;
    }
  } finally {
    calloc.free(buf);
    calloc.free(done);
  }
}

Uint8List _readFrame(_Win32 w, int h, DateTime deadline, {int step = 10}) {
  final header = _readExact(w, h, 4, deadline, step);
  return _readExact(w, h, frameLength(header), deadline, step);
}

/// Ровно [n] байт: ждать готовых байт (PeekNamedPipe, шаг [step] мс) до [deadline], затем ReadFile — он тогда не
/// блокирует.
Uint8List _readExact(_Win32 w, int h, int n, DateTime deadline, int step) {
  final out = Uint8List(n);
  final buf = calloc<Uint8>(n);
  final avail = calloc<Uint32>();
  final got = calloc<Uint32>();
  try {
    var off = 0;
    while (off < n) {
      if (w.peek(h, nullptr, 0, nullptr, avail, nullptr) == 0) {
        final err = w.lastError();
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          err == _errorBrokenPipe
              ? 'the service closed the pipe'
              : 'read: error $err',
        );
      }
      if (avail.value == 0) {
        if (DateTime.now().isAfter(deadline)) {
          throw IpcError(
            WindowsCodes.serviceUnavailable,
            'no answer from the service before the deadline',
          );
        }
        sleep(Duration(milliseconds: step));
        continue;
      }
      final want = n - off < avail.value ? n - off : avail.value;
      if (w.readFile(h, buf + off, want, got, nullptr) == 0) {
        throw IpcError(
          WindowsCodes.serviceUnavailable,
          'read: error ${w.lastError()}',
        );
      }
      off += got.value;
    }
    out.setAll(0, buf.asTypedList(n));
    return out;
  } finally {
    calloc.free(buf);
    calloc.free(avail);
    calloc.free(got);
  }
}
