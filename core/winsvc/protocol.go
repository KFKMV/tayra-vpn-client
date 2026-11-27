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
	"time"
)

// ProtocolVersion — версия протокола канала. Интерфейс и служба одной сборки говорят на одной версии; другая версия в
// hello — отказ ipc_version_mismatch (contract/ipc/README.md, «Версии»).
const ProtocolVersion = 1

// Пределы кадров (contract/ipc/README.md, «Кадр»; внешний аудит 03.11.2026). Канал открыт локальным интерактивным
// пользователям (PipeSDDL), а кто на том конце, служба узнаёт только после первого чтения: поэтому до проверки клиента
// служба читает лишь 4 байта заголовка, а тело запроса никогда не бывает больше нужного методу. Большой предел — только
// у кадров службы (ответы с журналом и лентой), их читает интерфейс.
const (
	// MaxFrame — предел кадра службы (ответ, событие): 16 МиБ. Самое большое — журнал службы (log.read, до LogReadMax) и
	// лента native-v1 (feed.state: сотни КиБ, до service.FeedMaxBytes в base64). Запросы клиента так велики не бывают
	// (MaxRequestFrameFor).
	MaxFrame = 16 << 20
	// MaxHelloFrame — предел первого кадра (hello: версия и сборка, меньше 200 байт): 4 КиБ. Заголовок длиннее — отказ
	// ipc_frame_too_large после проверки клиента, тело не читается.
	MaxHelloFrame = 4 << 10
	// MaxRequestFrame — предел запроса после hello для всех методов, кроме feed.start: 16 КиБ (самый длинный —
	// device.set с адресом ленты, сотни байт).
	MaxRequestFrame = 16 << 10
	// MaxStartFeedBytes — предел стартовой ленты feed.start после декодирования base64: 1 МиБ (решение владельца
	// 03.11.2026). Лента упаковки входа через бота помещается в одно сообщение Telegram вместе с сессией (VPN-system
	// appbootstrap.MaxText — 3400 знаков после gzip и шифрования; длиннее — панель урезает ленту по местам): на деле
	// несколько КиБ, а лента 40 нод × 10 входов и без сжатия — 182 КБ (замер 03.11.2026, docs/08, «Канал»). Больше —
	// start_feed_invalid: длина base64 проверяется до декодирования, длина ленты — ещё раз после. Ленту, которую служба
	// берёт с панели сама, этот предел не касается (service.FeedMaxBytes).
	MaxStartFeedBytes = 1 << 20
	// MaxStartFeedFrame — предел запроса feed.start: 2 МиБ — лента до MaxStartFeedBytes в base64 (1 398 104 байт) с
	// подписью, сроком и JSON запроса (TestStartFeedFrameFitsFeed).
	MaxStartFeedFrame = 2 << 20
	// RequestBudget — сколько памяти все соединения обоих каналов вместе держат под тела запросов (от чтения тела до
	// ответа): 4 МиБ — два самых больших запроса feed.start сразу (повтор, пока первый ещё не отвечен) или один такой и
	// обычные запросы на всех 32 соединениях (maxConns на два канала: 2 МиБ + 32 × 16 КиБ = 2,5 МиБ). Не хватает —
	// ipc_frame_too_large («no memory for the request now») и закрытие соединения: тело не читается. Без общего предела
	// 32 соединения заняли бы 32 × предел кадра.
	RequestBudget = 4 << 20
	// FrameBodyTimeout — за сколько должно прийти тело кадра после заголовка: 10 с (локальный канал передаёт 2 МиБ за
	// доли секунды). Дольше — соединение закрывается, память бюджета освобождается: клиент, который объявил длину и
	// не шлёт тело, не держит бюджет.
	FrameBodyTimeout = 10 * time.Second
)

// MaxRequestFrameFor — предел запроса метода method: hello — MaxHelloFrame, feed.start — MaxStartFeedFrame, остальные
// (и незнакомые) — MaxRequestFrame.
func MaxRequestFrameFor(method string) int {
	switch method {
	case MethodHello:
		return MaxHelloFrame
	case MethodFeedStart:
		return MaxStartFeedFrame
	default:
		return MaxRequestFrame
	}
}

// Имена каналов: команды (запрос — ответ) и события (служба → интерфейс).
const (
	CmdPipe    = `\\.\pipe\TayraVpn\cmd`
	EventsPipe = `\\.\pipe\TayraVpn\events`
)

// Методы протокола версии 1 (contract/ipc/ipc-v1.schema.json, перечень method). Набор узкий: «подключить по выбору
// ленты / отключить / состояние / адрес ленты устройства / ключ WireGuard» (W1) и «идентификатор устройства / лента для
// экранов / журнал службы» (W2), «срок хранения журнала службы / стартовая лента, подписанная панелью» (W2,
// решения 01.11.2026). Конфиг, адреса и маршруты служба берёт из ленты сама; произвольный конфиг, лента или маршрут по
// каналу не принимается — лента идёт из службы к интерфейсу владельца; единственное исключение — стартовая лента
// упаковки бота с подписью панели, которую служба проверяет ключом из своей сборки (feed.start). Остальные команды интерфейса
// (настройки службы, замеры, «Вернуть», журнал переключений…) интерфейс отклоняет сам кодом not_supported_on_windows.
const (
	MethodHello      = "hello"
	MethodStatus     = "status"
	MethodConnect    = "connect"
	MethodDisconnect = "disconnect"
	// MethodDeviceSet — адрес ленты устройства с токеном ({"feed_url": "https://…"}): служба хранит его под DPAPI.
	MethodDeviceSet = "device.set"
	// MethodDeviceClear — выход или удаление устройства: адрес ленты и лента удаляются, VPN отключается.
	MethodDeviceClear = "device.clear"
	// MethodWGKey — открытый ключ WireGuard/AmneziaWG устройства ({"rotate": false}) для PUT /v1/devices/{id}/wg-key.
	MethodWGKey = "wg.key"
	// MethodDeviceID — идентификатор устройства этого компьютера и его модель (DeviceIDResult): пробный период и «тот же
	// компьютер — то же устройство» на панели, как ANDROID_ID.
	MethodDeviceID = "device.id"
	// MethodFeedState — сохранённая лента службы для экранов (service.FeedView), без запроса к панели.
	MethodFeedState = "feed.state"
	// MethodFeedRefresh — запрос ленты по ETag сейчас и её итог (service.FeedView); до service.FeedTimeout.
	MethodFeedRefresh = "feed.refresh"
	// MethodLogRead — журнал службы для выгрузки в поддержку (LogResult): строки файлов log\service.log* или памяти.
	MethodLogRead = "log.read"
	// MethodLogRetention — срок хранения журнала службы ({"days": N}, log_retention_days приложения): служба хранит его в
	// state\ и применяет сама (logretention.go).
	MethodLogRetention = "log.retention"
	// MethodFeedStart — стартовая лента из упаковки входа через бота, подписанная панелью (startfeed.go): служба
	// проверяет подпись ключом из сборки сама и только тогда сохраняет ленту как свою.
	MethodFeedStart = "feed.start"
	// MethodBootConnect — «Подключать VPN при включении компьютера» ({"enabled": true}, vpn_connect_on_boot приложения):
	// служба хранит её в state\boot_connect и подключает VPN сама при первом своём запуске после включения Windows
	// (bootconnect.go).
	MethodBootConnect = "boot.connect"
)

// Methods — все методы протокола этой версии (сверяет TestContractMatchesCode).
var Methods = []string{MethodHello, MethodStatus, MethodConnect, MethodDisconnect, MethodDeviceSet, MethodDeviceClear, MethodWGKey,
	MethodDeviceID, MethodFeedState, MethodFeedRefresh, MethodLogRead, MethodLogRetention, MethodFeedStart, MethodBootConnect,
	MethodUpdateCheck, MethodUpdateInstall, MethodUpdateCancel, MethodUpdateState}

// DeviceSetParams — параметры device.set.
type DeviceSetParams struct {
	FeedURL string `json:"feed_url"`
}

// WGKeyParams — параметры wg.key; WGKeyResult — ответ.
type WGKeyParams struct {
	Rotate bool `json:"rotate"`
}

// WGKeyResult — открытый ключ (base64).
type WGKeyResult struct {
	PublicKey string `json:"public_key"`
}

// LogResult — ответ log.read: строки журнала службы, старые первыми. Больше LogReadMax байт — только последние строки,
// первой — строка о том, сколько не вошло.
type LogResult struct {
	Lines []string `json:"lines"`
}

// LogReadMax — предел ответа log.read: весь журнал с прежними файлами (DefaultLogMaxBytes × (DefaultLogKeep + 1) = 4
// МиБ) с запасом под JSON, в пределах кадра службы MaxFrame.
const LogReadMax = 6 << 20

// События канала events.
const (
	// EventStatus — состояние службы (то же, что ответ status); сразу после hello и при каждом изменении.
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
	// CodeFrameTooLarge — длина кадра 0 или больше предела (MaxFrame у кадра службы, MaxHelloFrame у первого,
	// MaxRequestFrameFor у запроса), или памяти под тело сейчас нет (RequestBudget). Лента feed.start больше
	// MaxStartFeedBytes в кадре до MaxStartFeedFrame — не этот код, а start_feed_invalid.
	CodeFrameTooLarge = "ipc_frame_too_large"
	// CodeInternal — паника или ошибка без кода в обработчике метода службы (место — в журнале службы).
	CodeInternal = "internal_error"
	// CodeNotOwner — VPN этого компьютера настроил другой пользователь Windows (владелец устройства, Owner): этому
	// пользователю метод недоступен, состояние — можно.
	CodeNotOwner = "vpn_not_owner"
)

// ErrorCodes — все коды, которые служба отдаёт в error.code (сверяет TestContractMatchesCode). Коды ядра
// (coreerr) приходят тем же полем и описаны в docs/05-errors.md, «Ядро».
var ErrorCodes = append([]string{CodeVersionMismatch, CodeClientRejected, CodeHelloRequired, CodeMethodUnknown,
	CodeFrameInvalid, CodeFrameTooLarge, CodeInternal, CodeNotOwner, CodeStartFeedOff, CodeStartFeedInvalid,
	CodeStartFeedSignature, CodeStartFeedExpired}, UpdateCodes...)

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
	// Signed — сборка подписана (SigningMode, signing.go) и служба проверяет издателя клиента (WinVerifyTrust). До
	// OV-сертификата — false (журнал: «unsigned build: publisher not checked»).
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

// ReadFrame — тело следующего кадра службы (ответ, событие) до MaxFrame: так читают ответы клиенты (команда
// администратора, тесты). Длина 0 или больше MaxFrame — *Error с CodeFrameTooLarge (тело не читается). Конец потока
// до заголовка — io.EOF; посреди кадра — io.ErrUnexpectedEOF. Служба читает запросы по частям — ReadFrameHeader и
// ReadFrameBody, с пределом метода и общим бюджетом (Server).
func ReadFrame(r io.Reader) ([]byte, error) {
	n, err := ReadFrameHeader(r)
	if err != nil {
		return nil, err
	}
	if err := CheckFrameLength(n, MaxFrame); err != nil {
		return nil, err
	}
	return ReadFrameBody(r, n)
}

// ReadFrameHeader — длина тела из 4 байт заголовка, без проверки предела (её делает CheckFrameLength: служба сначала
// проверяет клиента, потом длину). Память под тело здесь не берётся. Конец потока до заголовка — io.EOF.
func ReadFrameHeader(r io.Reader) (int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("read frame header: %w", err)
	}
	return int(binary.LittleEndian.Uint32(hdr[:])), nil
}

// CheckFrameLength — длина n от 1 до limit, иначе *Error с CodeFrameTooLarge.
func CheckFrameLength(n, limit int) error {
	if n == 0 || n > limit {
		return errorf(CodeFrameTooLarge, "frame of %d bytes (limit %d)", n, limit)
	}
	return nil
}

// ReadFrameBody — тело кадра длины n (уже проверенной CheckFrameLength). Обрыв — io.ErrUnexpectedEOF.
func ReadFrameBody(r io.Reader, n int) ([]byte, error) {
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("read frame body: %w", err)
	}
	return body, nil
}
