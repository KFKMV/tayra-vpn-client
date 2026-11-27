package winsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/coreinfo"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Conn — соединение канала: именованный канал на Windows, net.Pipe в тестах.
type Conn interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
}

// VerifyFunc — проверка клиента после заголовка первого кадра (на Windows олицетворение клиента возможно только после
// чтения из канала, и 4 байт заголовка для этого хватает): кто он (Caller) — клиент принят, ошибка — причина отказа для
// журнала службы. Клиент получает только код ipc_client_rejected. Тело первого кадра служба читает только у принятого
// клиента (handshake).
type VerifyFunc func() (Caller, error)

// Access — кто из принятых клиентов может вызывать метод и кем он приходится владельцу устройства (Owner у службы).
type Access interface {
	// Allow — nil или ошибка с кодом (vpn_not_owner).
	Allow(c Caller, method string) error
	// Relation — none, self или other (поле owner состояния).
	Relation(c Caller) string
}

type callerKey struct{}

// CallerFrom — вызывающий метода (обработчик получает его в ctx). Нет — это вызов не из канала (ошибка программы).
func CallerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// Handler — метод протокола: params (может быть пустым) → результат (кодируется в JSON) или ошибка. *Error и
// *coreerr.Error уходят клиенту своим кодом; любая другая ошибка и паника — internal_error со строкой в журнале.
type Handler func(ctx context.Context, params json.RawMessage) (any, error)

// Server — протокол канала поверх соединений (contract/ipc/README.md). Один Server обслуживает оба канала.
type Server struct {
	log     engine.Logger
	build   string
	signed  bool
	hello   time.Duration
	methods map[string]Handler
	base    Status
	access  Access
	// budget — память под тела запросов всех соединений (RequestBudget); bodyTimeout — срок тела кадра после заголовка
	// (FrameBodyTimeout). Тесты ставят свои.
	budget      *frameBudget
	bodyTimeout time.Duration

	mu  sync.Mutex
	vpn func() service.Status
	// direct — итог проверки сети мимо туннеля (DirectChecker.Result, поле direct_net); nil — проверки нет.
	direct func() *DirectNet
	subs   map[*subscriber]struct{}
}

// ServerOptions — параметры Server. Значений по умолчанию здесь нет: их задаёт Defaults и пишет в журнал при запуске.
type ServerOptions struct {
	Log engine.Logger
	// Build — сборка службы (Build).
	Build string
	// Signed — сборка подписана, издатель клиента проверяется (до OV-сертификата — false).
	Signed bool
	// HelloTimeout — сколько ждать первый кадр (hello) после подключения.
	HelloTimeout time.Duration
	// Access — кто может вызывать методы (служба: Owner, владелец устройства).
	Access Access
}

// NewServer — сервер протокола: hello и status (состояние VPN — SetVPN, до него «не подключено»; движки сборки);
// остальные методы регистрирует служба (Handle).
func NewServer(o ServerOptions) (*Server, error) {
	if o.Log == nil || o.Build == "" || o.HelloTimeout <= 0 || o.Access == nil {
		return nil, fmt.Errorf("ipc server options: log %t, build %q, hello timeout %s, access %t", o.Log != nil, o.Build,
			o.HelloTimeout, o.Access != nil)
	}
	engines, err := coreinfo.Engines()
	if err != nil {
		return nil, fmt.Errorf("ipc server: engines: %w", err)
	}
	s := &Server{log: o.Log, build: o.Build, signed: o.Signed, hello: o.HelloTimeout, access: o.Access,
		budget: newFrameBudget(RequestBudget), bodyTimeout: FrameBodyTimeout, subs: map[*subscriber]struct{}{}}
	s.base = Status{Status: service.Status{State: service.StateDisconnected, KillSwitch: service.KillSwitchOff,
		Variants: []service.Variant{}}, Core: coreinfo.Version, Build: o.Build, Protocol: ProtocolVersion, Engines: engines}
	s.methods = map[string]Handler{
		MethodStatus: func(ctx context.Context, _ json.RawMessage) (any, error) {
			c, _ := CallerFrom(ctx)
			return s.Status(c), nil
		},
	}
	return s, nil
}

// Handle — метод протокола (служба регистрирует connect, disconnect, device.*, wg.key; методы — Methods).
func (s *Server) Handle(method string, h Handler) { s.methods[method] = h }

// SetVPN — откуда брать состояние VPN для status (автомат службы, service.Machine.Status); nil — «не подключено».
func (s *Server) SetVPN(f func() service.Status) {
	s.mu.Lock()
	s.vpn = f
	s.mu.Unlock()
}

// SetDirectNet — откуда брать итог проверки сети мимо туннеля для поля direct_net (DirectChecker.Result); nil — поля нет.
func (s *Server) SetDirectNet(f func() *DirectNet) {
	s.mu.Lock()
	s.direct = f
	s.mu.Unlock()
}

// Status — текущее состояние службы для вызывающего c (ответ status и первое событие канала events).
func (s *Server) Status(c Caller) Status {
	s.mu.Lock()
	f, d := s.vpn, s.direct
	s.mu.Unlock()
	st := s.base
	if f != nil {
		st.Status = f()
	}
	if d != nil {
		st.DirectNet = d()
	}
	st.Owner = s.access.Relation(c)
	return st
}

// withVPN — состояние службы с данным состоянием VPN v и итогом проверки сети d для вызывающего c (данные события
// status).
func (s *Server) withVPN(v service.Status, d *DirectNet, c Caller) Status {
	st := s.base
	st.Status = v
	st.DirectNet = d
	st.Owner = s.access.Relation(c)
	return st
}

// Status — ответ status и данные события status: состояние VPN (service.Status: состояние автомата, код отказа, текущий
// вариант, kill switch, варианты ленты), кем вызывающий приходится владельцу устройства и что за ядро в службе (как
// engines() на Android). Адресов, ключей, адреса ленты, SID и параметров серверов здесь нет.
type Status struct {
	service.Status
	// Owner — кем вызывающий приходится владельцу устройства: none, self, other (Owner.Relation).
	Owner string `json:"owner"`
	// DirectNet — итог проверки сети мимо туннеля, пока VPN не подключён (netcheck.go); нет — проверки не было или VPN
	// с тех пор подключался.
	DirectNet *DirectNet        `json:"direct_net,omitempty"`
	Core      string            `json:"core"`
	Build     string            `json:"build"`
	Protocol  int               `json:"protocol"`
	Engines   []coreinfo.Engine `json:"engines"`
}

// ServeCmd — канал команд: hello с проверкой клиента, затем запрос — ответ до закрытия клиентом или ctx. Соединение
// закрывается здесь. Ошибка — почему соединение кончилось не по закрытию клиентом (для журнала; клиенту уже ответили).
func (s *Server) ServeCmd(ctx context.Context, c Conn, verify VerifyFunc) error {
	defer s.closeConn(c, "cmd")
	stop := context.AfterFunc(ctx, func() { s.closeConn(c, "cmd") })
	defer stop()
	caller, err := s.handshake(c, verify)
	if err != nil {
		return err
	}
	cctx := context.WithValue(ctx, callerKey{}, caller)
	for {
		body, release, err := s.readRequest(c)
		if errors.Is(err, io.EOF) {
			return nil
		}
		var fe *Error
		if errors.As(err, &fe) {
			// Длина вне предела или памяти нет: тело не прочитано, следующего кадра в потоке не найти — ответ и закрытие.
			return errors.Join(fe, s.reply(c, 0, nil, fe))
		}
		if err != nil {
			return err
		}
		err = s.serveRequest(cctx, c, caller, body)
		release()
		if err != nil {
			return err
		}
	}
}

// serveRequest — один запрос канала команд: разбор (предел метода — decodeRequest), права, обработчик, ответ. Ошибка —
// только сбой ответа (соединение тогда закрывается); отказ запроса уходит клиенту ответом, соединение живо.
func (s *Server) serveRequest(ctx context.Context, c Conn, caller Caller, body []byte) error {
	req, rerr := decodeRequest(body)
	if rerr != nil {
		return s.reply(c, req.ID, nil, rerr)
	}
	var out any
	var herr error
	switch h, ok := s.methods[req.Method]; {
	case req.Method == MethodHello:
		herr = errorf(CodeHelloRequired, "hello is done once per connection")
	case !ok:
		herr = errorf(CodeMethodUnknown, "method %q is not in protocol %d", req.Method, ProtocolVersion)
	default:
		if herr = s.access.Allow(caller, req.Method); herr == nil {
			out, herr = s.call(ctx, req, h)
		}
	}
	return s.reply(c, req.ID, out, herr)
}

// readRequest — следующий запрос после hello: заголовок, предел самого большого запроса (MaxStartFeedFrame; предел
// метода проверяет decodeRequest), память из бюджета и тело за bodyTimeout. release — вернуть память бюджета (после
// ответа). *Error — ответить и закрыть соединение: тело не прочитано.
func (s *Server) readRequest(c Conn) (body []byte, release func(), err error) {
	n, err := ReadFrameHeader(c)
	if err != nil {
		return nil, nil, err
	}
	if err := CheckFrameLength(n, MaxStartFeedFrame); err != nil {
		return nil, nil, err
	}
	if err := c.SetReadDeadline(time.Now().Add(s.bodyTimeout)); err != nil {
		return nil, nil, fmt.Errorf("frame body deadline: %w", err)
	}
	body, release, err = s.readBody(c, n)
	if err != nil {
		return nil, nil, err
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		release()
		return nil, nil, fmt.Errorf("clear frame body deadline: %w", err)
	}
	return body, release, nil
}

// readBody — тело кадра длины n (предел уже проверен) в памяти из бюджета: памяти нет — *Error с CodeFrameTooLarge,
// тело не читается. release — вернуть память.
func (s *Server) readBody(c Conn, n int) ([]byte, func(), error) {
	if used, ok := s.budget.take(n); !ok {
		return nil, nil, errorf(CodeFrameTooLarge, "no memory for a request of %d bytes now: %d of %d bytes are held by "+
			"other requests", n, used, s.budget.total)
	}
	release := func() { s.budget.give(n) }
	body, err := ReadFrameBody(c, n)
	if err != nil {
		release()
		return nil, nil, err
	}
	return body, release, nil
}

// frameBudget — общий бюджет памяти под тела запросов всех соединений обоих каналов (RequestBudget): без него 32
// соединения (maxConns на канал) держали бы 32 предела кадра сразу. Не ждёт: памяти нет — отказ (readBody).
type frameBudget struct {
	total int

	mu   sync.Mutex
	used int
}

func newFrameBudget(total int) *frameBudget { return &frameBudget{total: total} }

// take — занять n байт; нет — false и сколько занято сейчас.
func (b *frameBudget) take(n int) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.total {
		return b.used, false
	}
	b.used += n
	return b.used, true
}

// give — вернуть n байт.
func (b *frameBudget) give(n int) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

// inUse — сколько занято (тесты: после соединений бюджет пуст).
func (b *frameBudget) inUse() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// ServeEvents — канал событий: hello с проверкой клиента, затем событие status сразу и каждое PublishStatus и Publish
// до закрытия. Состояние — своё для каждого подписчика (поле owner). Канал односторонний: кадр от клиента после hello —
// закрытие со строкой в журнале.
func (s *Server) ServeEvents(ctx context.Context, c Conn, verify VerifyFunc) error {
	defer s.closeConn(c, "events")
	stop := context.AfterFunc(ctx, func() { s.closeConn(c, "events") })
	defer stop()
	caller, err := s.handshake(c, verify)
	if err != nil {
		return err
	}
	sub := &subscriber{ch: make(chan []byte, eventQueue), caller: caller}
	s.mu.Lock()
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, sub)
		s.mu.Unlock()
	}()
	first, err := encodeEvent(EventStatus, s.Status(caller))
	if err != nil {
		return err
	}
	if err := WriteFrame(c, first); err != nil {
		return err
	}
	closed := make(chan error, 1)
	go func() {
		// Только заголовок: тело кадра клиента здесь не нужно и не читается (память под него не берётся).
		n, err := ReadFrameHeader(c)
		if errors.Is(err, io.EOF) {
			err = nil
		} else if err == nil {
			err = fmt.Errorf("events channel is one-way: the client sent a frame of %d bytes after hello (not read)", n)
		}
		closed <- err
	}()
	for {
		select {
		case err := <-closed:
			return err
		case b, ok := <-sub.ch:
			if !ok {
				return fmt.Errorf("events: client is %d events behind, connection closed", eventQueue)
			}
			if err := WriteFrame(c, b); err != nil {
				return err
			}
		}
	}
}

// eventQueue — сколько событий ждут отправки одному клиенту; больше — клиент не читает, соединение закрывается (он
// подключится заново и получит текущее состояние первым событием), служба не копит память на него.
const eventQueue = 64

type subscriber struct {
	ch     chan []byte
	caller Caller
	gone   bool
}

// Publish — событие с одними данными всем подключённым клиентам канала events.
func (s *Server) Publish(event string, data any) error {
	b, err := encodeEvent(event, data)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.subs {
		s.send(sub, b)
	}
	return nil
}

// PublishStatus — событие status с состоянием VPN v: каждому подписчику — со своим полем owner.
func (s *Server) PublishStatus(v service.Status) error {
	s.mu.Lock()
	d := s.direct
	s.mu.Unlock()
	var direct *DirectNet
	if d != nil {
		direct = d()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.subs {
		b, err := encodeEvent(EventStatus, s.withVPN(v, direct, sub.caller))
		if err != nil {
			return err
		}
		s.send(sub, b)
	}
	return nil
}

// send — кадр подписчику; очередь полна (клиент не читает) — его соединение закрывается со строкой журнала. Под s.mu.
func (s *Server) send(sub *subscriber, b []byte) {
	if sub.gone {
		return
	}
	select {
	case sub.ch <- b:
	default:
		sub.gone = true
		close(sub.ch)
		s.log.Log(engine.LevelWarn, fmt.Sprintf("events: a client does not read, its connection is closed (%d events queued)", eventQueue))
	}
}

func encodeEvent(event string, data any) ([]byte, error) {
	d, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("encode event %s: %w", event, err)
	}
	b, err := json.Marshal(Event{Event: event, Data: d})
	if err != nil {
		return nil, fmt.Errorf("encode event %s: %w", event, err)
	}
	return b, nil
}

// RejectedError — клиент не принят (ipc_client_rejected): Reason — причина для журнала службы (своя строка службы:
// имя файла, номера сессий, уровень — без параметров серверов, поэтому без redact), ReplyErr — сбой ответа клиенту.
type RejectedError struct {
	Reason   error
	ReplyErr error
}

func (e *RejectedError) Error() string {
	if e.ReplyErr != nil {
		return fmt.Sprintf("%s: %v (reply: %v)", CodeClientRejected, e.Reason, e.ReplyErr)
	}
	return fmt.Sprintf("%s: %v", CodeClientRejected, e.Reason)
}

func (e *RejectedError) Unwrap() []error { return []error{e.Reason, e.ReplyErr} }

// handshake — заголовок первого кадра, проверка клиента, затем тело и hello; ответ — кто клиент. Порядок намеренный:
// клиент, которого служба не приняла, не узнаёт даже версий (ответ — только ipc_client_rejected), а память под тело
// первого кадра (не больше MaxHelloFrame, из бюджета) служба берёт только у принятого клиента: до проверки канал
// открыт любому локальному интерактивному пользователю (PipeSDDL). Номер hello до проверки неизвестен — ответ отказа
// с id 0 (интерфейс берёт код ошибки раньше номера).
func (s *Server) handshake(c Conn, verify VerifyFunc) (Caller, error) {
	var none Caller
	if err := c.SetReadDeadline(time.Now().Add(s.hello)); err != nil {
		return none, fmt.Errorf("hello deadline: %w", err)
	}
	n, err := ReadFrameHeader(c)
	if err != nil {
		return none, fmt.Errorf("no hello within %s: %w", s.hello, err)
	}
	caller, verr := verify()
	if verr != nil {
		werr := s.reply(c, 0, nil, errorf(CodeClientRejected, "the vpn service did not accept this client"))
		return none, &RejectedError{Reason: verr, ReplyErr: werr}
	}
	var fe *Error
	if err := CheckFrameLength(n, MaxHelloFrame); errors.As(err, &fe) {
		return none, errors.Join(fe, s.reply(c, 0, nil, fe))
	}
	// Срок тела hello — тот же срок hello (стоит с начала соединения).
	body, release, err := s.readBody(c, n)
	if errors.As(err, &fe) {
		return none, errors.Join(fe, s.reply(c, 0, nil, fe))
	}
	if err != nil {
		return none, fmt.Errorf("no hello within %s: %w", s.hello, err)
	}
	defer release()
	req, rerr := decodeRequest(body)
	if rerr != nil {
		return none, errors.Join(rerr, s.reply(c, req.ID, nil, rerr))
	}
	if req.Method != MethodHello {
		e := errorf(CodeHelloRequired, "the first message is %q, not hello", req.Method)
		return none, errors.Join(e, s.reply(c, req.ID, nil, e))
	}
	var p HelloParams
	if err := strictDecode(req.Params, &p); err != nil {
		e := errorf(CodeFrameInvalid, "hello params: %v", err)
		return none, errors.Join(e, s.reply(c, req.ID, nil, e))
	}
	if p.Protocol != ProtocolVersion {
		e := errorf(CodeVersionMismatch, "client protocol %d, service protocol %d (client build %q, service build %q)",
			p.Protocol, ProtocolVersion, p.Build, s.build)
		return none, errors.Join(e, s.reply(c, req.ID, nil, e))
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return none, fmt.Errorf("clear hello deadline: %w", err)
	}
	s.log.Log(engine.LevelInfo, fmt.Sprintf("ipc: client build %q connected (protocol %d)", redact.Line(p.Build), p.Protocol))
	return caller, s.reply(c, req.ID, HelloResult{Protocol: ProtocolVersion, Build: s.build, Core: coreinfo.Version, Signed: s.signed}, nil)
}

// call — обработчик с перехватом паники: паника не роняет службу, а становится internal_error с местом в журнале.
func (s *Server) call(ctx context.Context, req Request, h Handler) (out any, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Log(engine.LevelError, fmt.Sprintf("ipc: panic in method %s: %s\n%s", req.Method,
				redact.Line(fmt.Sprint(r)), redact.Line(string(debug.Stack()))))
			out, err = nil, errorf(CodeInternal, "panic in method %s", req.Method)
		}
	}()
	return h(ctx, req.Params)
}

// reply — ответ на запрос id: результат или ошибка с кодом.
func (s *Server) reply(c Conn, id uint64, out any, herr error) error {
	resp := Response{ID: id}
	if herr != nil {
		resp.Error = s.wireError(herr)
	} else {
		b, err := json.Marshal(out)
		if err != nil {
			s.log.Log(engine.LevelError, fmt.Sprintf("ipc: encode result: %v", err))
			resp.Error = errorf(CodeInternal, "result is not encodable")
		} else {
			resp.Result = b
		}
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	return WriteFrame(c, b)
}

// wireError — ошибка для клиента: свой код канала, код ядра или internal_error (тогда ошибка целиком — в журнал).
func (s *Server) wireError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var ce *coreerr.Error
	if errors.As(err, &ce) {
		return &Error{Code: ce.Code, Message: redact.Line(ce.Error())}
	}
	var se *service.CodeError
	if errors.As(err, &se) {
		return &Error{Code: se.Code, Message: redact.Line(se.Message)}
	}
	s.log.Log(engine.LevelError, "ipc: error without a code: "+redact.Line(err.Error()))
	return errorf(CodeInternal, "error without a code (see the service log)")
}

// closeConn — закрыть соединение. ServeCmd и ServeEvents закрывают его и по ctx, и на выходе: повторное закрытие —
// не событие; любая другая ошибка закрытия — строка журнала (debug: клиенту уже ответили, на работу службы не влияет).
func (s *Server) closeConn(c Conn, which string) {
	if err := c.Close(); err != nil && !isAlreadyClosed(err) {
		s.log.Log(engine.LevelDebug, fmt.Sprintf("ipc %s: close: %v", which, err))
	}
}

func isAlreadyClosed(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}

// decodeRequest — запрос строго: незнакомое поле, нет method — ipc_frame_invalid; тело больше предела своего метода
// (MaxRequestFrameFor) — ipc_frame_too_large, до полного разбора (params большого запроса не копируются). id
// возвращается, если разобрался, — для ответа с тем же id.
func decodeRequest(body []byte) (Request, *Error) {
	var req Request
	var probe struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
	}
	probed := json.Unmarshal(body, &probe) == nil
	if probed {
		req.ID = probe.ID
	}
	if limit := MaxRequestFrameFor(probe.Method); len(body) > limit {
		return req, errorf(CodeFrameTooLarge, "request %q of %d bytes (limit %d)", probe.Method, len(body), limit)
	}
	if err := strictDecode(body, &req); err != nil {
		if probed {
			req.ID = probe.ID
		}
		return req, errorf(CodeFrameInvalid, "request: %v", err)
	}
	if req.Method == "" {
		return req, errorf(CodeFrameInvalid, "request without a method")
	}
	return req, nil
}

// strictDecode — JSON в v без незнакомых полей и без хвоста; пустые params — пустой объект.
func strictDecode(b []byte, v any) error {
	if len(bytes.TrimSpace(b)) == 0 {
		b = []byte("{}")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("data after the json value")
	}
	return nil
}
