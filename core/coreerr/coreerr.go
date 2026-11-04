// Package coreerr — ошибки ядра с постоянным кодом. Код видят служба VPN и интерфейс: по нему показывается текст на
// языке пользователя (ключ errors.<код> в ARB приложения), описание каждого кода — docs/05-errors.md.
package coreerr

import (
	"errors"
	"fmt"
)

// Коды ошибок ядра. Новый код добавляется сюда, в docs/05-errors.md и в ARB приложения (errors.<код>).
const (
	// FeedJSONInvalid — тело ленты не JSON или поле не того типа.
	FeedJSONInvalid = "feed_json_invalid"
	// FeedSchemaUnsupported — schema_version ленты не та, что понимает эта версия приложения.
	FeedSchemaUnsupported = "feed_schema_unsupported"
	// FeedRequirementUnknown — незнакомое значение требования защиты (requirements): приложение не может
	// подтвердить, что выполнит его, и не подключается, пока его не обновят.
	FeedRequirementUnknown = "feed_requirement_unknown"
	// EngineUnsupported — движок входа незнаком этой версии приложения.
	EngineUnsupported = "engine_unsupported"
	// EngineNotBuilt — движок известен, но не встроен в эту сборку (собрана без нужного тега сборки или заглушка).
	EngineNotBuilt = "engine_not_built"
	// ProfileUnsupported — движок есть, но этот профиль им пока не поддерживается.
	ProfileUnsupported = "profile_unsupported"
	// EndpointInvalid — у входа нет обязательных параметров (адрес, порт, протокол).
	EndpointInvalid = "endpoint_invalid"

	// Коды запуска туннеля (Ф0-3, core/tunnel).

	// TunnelOptionsInvalid — параметры запуска от службы неверны: нет дескриптора TUN, неверный адрес DNS, адрес
	// замера и т. п. (ошибка программы службы).
	TunnelOptionsInvalid = "tunnel_options_invalid"
	// EndpointNotFound — службе нужен вход, которого нет в ленте или который эта сборка не может запустить.
	EndpointNotFound = "endpoint_not_found"
	// NoUsableEndpoint — в ленте нет ни одного входа, который эта сборка может запустить.
	NoUsableEndpoint = "no_usable_endpoint"
	// NodeResolveFailed — адрес входа не разрешился через DNS текущей сети (вне туннеля).
	NodeResolveFailed = "node_resolve_failed"
	// ProtectFailed — VpnService.protect не защитил сокет движка: соединение не открывается, иначе оно ушло бы в
	// TUN по кругу.
	ProtectFailed = "protect_failed"
	// WGKeyMissing — для входа WireGuard/AmneziaWG нет приватного ключа устройства.
	WGKeyMissing = "wg_private_key_missing"
	// WGKeyInvalid — приватный ключ устройства не base64 от 32 байт (испорчен в хранилище службы) или пару ключей не
	// удалось создать (нет случайных байт).
	WGKeyInvalid = "wg_private_key_invalid"
	// EngineStartFailed — движок не принял собранный конфиг или не запустился.
	EngineStartFailed = "engine_start_failed"
	// ProbeFailed — замер варианта реальным HTTP-запросом через туннель не прошёл.
	ProbeFailed = "probe_failed"
	// SystemPathFailed — служба Windows: вход ответил на замер, но путь системы через TUN — нет (DNS адаптера TUN или
	// HTTP сокетом без привязки, как у программы пользователя; tunnel.SystemProbe): «подключено» не показывается, автомат
	// пробует следующий вариант.
	SystemPathFailed = "system_path_failed"
	// TunnelClosed — туннель уже остановлен.
	TunnelClosed = "tunnel_closed"
	// InternalError — паника внутри ядра, перехваченная на границе gomobile (текст — место и стек без адресов).
	InternalError = "internal_error"
	// NotSupportedOnWindows — действие есть на Android, а в сборке для Windows ещё не сделано (этапы W1–W4,
	// docs/08-windows-architecture.md): ядро и служба tayra-service отказывают с этим кодом явно, а не молча. Тот же код
	// отдаёт интерфейс Windows для команд, которых у службы пока нет.
	NotSupportedOnWindows = "not_supported_on_windows"
)

// Error — ошибка с кодом. Message — английский текст для журнала (без адресов, ключей и UUID), Err — причина.
type Error struct {
	Code    string
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return e.Code + ": " + e.Message
}

func (e *Error) Unwrap() error { return e.Err }

// New — ошибка с кодом code и текстом для журнала.
func New(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Wrap — ошибка с кодом code поверх причины err.
func Wrap(code string, err error, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Err: err}
}

// Code — код ошибки err или "", если в цепочке нет *Error. Пустой код вызывающий показывает как внутреннюю
// ошибку ядра (internal_error) и пишет err в журнал целиком — так ошибка без кода не теряется.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
