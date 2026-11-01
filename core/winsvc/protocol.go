// Package winsvc — служба Windows TayraVpn (tayra-service.exe, docs/08-windows-architecture.md): обработчик SCM, канал
// интерфейс ↔ служба (именованные каналы \\.\pipe\TayraVpn\cmd и \\.\pipe\TayraVpn\events), журнал с ротацией,
// DPAPI и папка данных C:\ProgramData\Tayra с ACL.
//
// Протокол канала (contract/ipc/README.md, схема contract/ipc/ipc-v1.schema.json) и его разбор — кросс-платформенные
// (этот файл, session.go): их тесты идут и на Linux. Всё, что зовёт Windows (канал, SCM, токены, DPAPI, ACL), — в файлах
// *_windows.go, их тесты — с //go:build windows (CI на Windows).
//
// Запрет запуска процессов: в службе нет os/exec и CreateProcess/ShellExecute (кроме своего подписанного updater — этап
// W4); проверяет golangci-lint (forbidigo, core/.golangci.yml) в workflow windows.yml.
package winsvc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ProtocolVersion — версия протокола канала. Интерфейс и служба одной сборки говорят на одной версии; другая версия в
// hello — отказ ipc_version_mismatch (contract/ipc/README.md, «Версии»).
const ProtocolVersion = 1

// MaxFrame — предел тела кадра: 16 МиБ. Больше — ipc_frame_too_large, соединение закрывается (иначе один кадр занял
// бы память службы без предела). Лента native-v1 (самое большое, что пойдёт по каналу в W1) — сотни КиБ.
const MaxFrame = 16 << 20

// Имена каналов: команды (запрос — ответ) и события (служба → интерфейс).
const (
	CmdPipe    = `\\.\pipe\TayraVpn\cmd`
	EventsPipe = `\\.\pipe\TayraVpn\events`
)

// Методы протокола версии 1 (contract/ipc/ipc-v1.schema.json, перечень method). Остальные команды интерфейса служба
// получит в W1–W2; до тех пор интерфейс отвечает на них сам кодом not_supported_on_windows, не обращаясь к службе.
const (
	MethodHello  = "hello"
	MethodStatus = "status"
)

// Methods — все методы протокола этой версии (сверяет TestContractMatchesCode).
var Methods = []string{MethodHello, MethodStatus}

// События канала events.
const (
	// EventStatus — состояние службы (то же, что ответ status); сразу после hello и при каждом изменении (W1).
	EventStatus = "status"
)

// Events — все события протокола этой версии.
var Events = []string{EventStatus}

// Коды ошибок канала (docs/05-errors.md, «Служба Windows»). Код видит интерфейс: по нему — текст на языке
// пользователя (ARB error<Код>) или строка журнала.
const (
	// CodeVersionMismatch — версия протокола в hello не ProtocolVersion: интерфейс и служба разных сборок.
	CodeVersionMismatch = "ipc_version_mismatch"
	// CodeClientRejected — служба не приняла клиента: не Tayra.exe из папки службы, не интерактивная сессия, чужой
	// пользователь сессии или уровень олицетворения не «идентификация». Причина — только в журнале службы.
	CodeClientRejected = "ipc_client_rejected"
	// CodeHelloRequired — первое сообщение не hello (или hello второй раз).
	CodeHelloRequired = "ipc_hello_required"
	// CodeMethodUnknown — метода нет в этой версии протокола.
	CodeMethodUnknown = "ipc_method_unknown"
	// CodeFrameInvalid — кадр не JSON нужной формы (нет id или method, лишние поля, params не того вида).
	CodeFrameInvalid = "ipc_frame_invalid"
	// CodeFrameTooLarge — длина кадра больше MaxFrame или 0.
	CodeFrameTooLarge = "ipc_frame_too_large"
	// CodeInternal — паника или ошибка без кода в обработчике метода службы (место — в журнале службы).
	CodeInternal = "internal_error"
)

// ErrorCodes — все коды, которые служба отдаёт в error.code (сверяет TestContractMatchesCode). Коды ядра
// (coreerr) приходят тем же полем и описаны в docs/05-errors.md, «Ядро».
var ErrorCodes = []string{CodeVersionMismatch, CodeClientRejected, CodeHelloRequired, CodeMethodUnknown,
	CodeFrameInvalid, CodeFrameTooLarge, CodeInternal}

// Request — запрос интерфейса: id — его номер (ответ несёт тот же), method — метод, params — объект параметров или
// его нет.
type Request struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response — ответ службы: ровно одно из result и error.
type Response struct {
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Event — событие службы в канале events.
type Event struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// Error — ошибка в ответе: постоянный код и английский текст для журнала (без параметров серверов).
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// errorf — ошибка канала с кодом.
func errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// HelloParams — первое сообщение клиента.
type HelloParams struct {
	// Protocol — версия протокола клиента (ProtocolVersion его сборки).
	Protocol int `json:"protocol"`
	// Build — сборка интерфейса («0.1.20+21»): только для журнала службы.
	Build string `json:"build"`
}

// HelloResult — ответ на hello.
type HelloResult struct {
	Protocol int `json:"protocol"`
	// Build — сборка службы (Build, ldflags -X); "dev" — без метки сборки, это видно в журнале.
	Build string `json:"build"`
	// Core — версия tayra-core (coreinfo.Version).
	Core string `json:"core"`
	// Signed — сборка подписана и служба проверяет издателя клиента (WinVerifyTrust). До OV-сертификата — false
	// (журнал: «unsigned build: publisher not checked»).
	Signed bool `json:"signed"`
}

// WriteFrame — кадр: длина тела 4 байта (uint32, little-endian), затем тело (UTF-8 JSON).
func WriteFrame(w io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > MaxFrame {
		return errorf(CodeFrameTooLarge, "frame of %d bytes (limit %d)", len(body), MaxFrame)
	}
	buf := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	return nil
}

// ReadFrame — тело следующего кадра. Длина 0 или больше MaxFrame — *Error с CodeFrameTooLarge (тело не читается:
// соединение после этого закрывается). Конец потока до заголовка — io.EOF; посреди кадра — io.ErrUnexpectedEOF.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("read frame header: %w", err)
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, errorf(CodeFrameTooLarge, "frame of %d bytes (limit %d)", n, MaxFrame)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("read frame body: %w", err)
	}
	return body, nil
}
