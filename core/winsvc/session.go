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
)

// Conn — соединение канала: именованный канал на Windows, net.Pipe в тестах.
type Conn interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
}

// VerifyFunc — проверка клиента после первого прочитанного кадра (на Windows олицетворение клиента возможно только
// после чтения из канала): nil — клиент принят, иначе причина отказа для журнала службы. Клиент получает только код
// ipc_client_rejected.
type VerifyFunc func() error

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
	status  Status

	mu   sync.Mutex
	subs map[*subscriber]struct{}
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
}

// NewServer — сервер протокола с методами версии 1: status отдаёт состояние «не подключено» и движки сборки.
func NewServer(o ServerOptions) (*Server, error) {
	if o.Log == nil || o.Build == "" || o.HelloTimeout <= 0 {
		return nil, fmt.Errorf("ipc server options: log %t, build %q, hello timeout %s", o.Log != nil, o.Build, o.HelloTimeout)
	}
	engines, err := coreinfo.Engines()
	if err != nil {
		return nil, fmt.Errorf("ipc server: engines: %w", err)
	}
	s := &Server{log: o.Log, build: o.Build, signed: o.Signed, hello: o.HelloTimeout, subs: map[*subscriber]struct{}{}}
	s.status = Status{State: StateDisconnected, Core: coreinfo.Version, Build: o.Build, Protocol: ProtocolVersion, Engines: engines}
	s.methods = map[string]Handler{
		MethodStatus: func(context.Context, json.RawMessage) (any, error) { return s.Status(), nil },
	}
	return s, nil
}

// Status — текущее состояние службы (ответ status и первое событие канала events).
func (s *Server) Status() Status { return s.status }

// Состояния туннеля в Status.State. W0 знает только «не подключено»: туннеля в службе ещё нет (W1).
const StateDisconnected = "disconnected"

// Status — ответ status и данные события status: состояние туннеля и что за ядро в службе (как engines() на
// Android). Адресов, ключей и параметров серверов здесь нет.
type Status struct {
	State    string            `json:"state"`
	Core     string            `json:"core"`
	Build    string            `json:"build"`
	Protocol int               `json:"protocol"`
	Engines  []coreinfo.Engine `json:"engines"`
}

// ServeCmd — канал команд: hello с проверкой клиента, затем запрос — ответ до закрытия клиентом или ctx. Соединение
// закрывается здесь. Ошибка — почему соединение кончилось не по закрытию клиентом (для журнала; клиенту уже ответили).
func (s *Server) ServeCmd(ctx context.Context, c Conn, verify VerifyFunc) error {
	defer s.closeConn(c, "cmd")
	stop := context.AfterFunc(ctx, func() { s.closeConn(c, "cmd") })
	defer stop()
	if err := s.handshake(c, verify); err != nil {
		return err
	}
	for {
		body, err := ReadFrame(c)
		if errors.Is(err, io.EOF) {
			return nil
		}
		var fe *Error
		if errors.As(err, &fe) {
			// Длина вне предела: тело не прочитано, следующего кадра в потоке не найти — ответ и закрытие.
			return errors.Join(fe, s.reply(c, 0, nil, fe))
		}
		if err != nil {
			return err
		}
		req, rerr := decodeRequest(body)
		if rerr != nil {
			if err := s.reply(c, req.ID, nil, rerr); err != nil {
				return err
			}
			continue
		}
		var out any
		var herr error
		switch h, ok := s.methods[req.Method]; {
		case req.Method == MethodHello:
			herr = errorf(CodeHelloRequired, "hello is done once per connection")
		case !ok:
			herr = errorf(CodeMethodUnknown, "method %q is not in protocol %d", req.Method, ProtocolVersion)
		default:
			out, herr = s.call(ctx, req, h)
		}
		if err := s.reply(c, req.ID, out, herr); err != nil {
			return err
		}
	}
}

// ServeEvents — канал событий: hello с проверкой клиента, затем событие status сразу и каждое Publish до закрытия.
// Канал односторонний: кадр от клиента после hello — закрытие со строкой в журнале.
func (s *Server) ServeEvents(ctx context.Context, c Conn, verify VerifyFunc, status func() any) error {
	defer s.closeConn(c, "events")
	stop := context.AfterFunc(ctx, func() { s.closeConn(c, "events") })
	defer stop()
	if err := s.handshake(c, verify); err != nil {
		return err
	}
	sub := &subscriber{ch: make(chan []byte, eventQueue)}
	s.mu.Lock()
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, sub)
		s.mu.Unlock()
	}()
	first, err := encodeEvent(EventStatus, status())
	if err != nil {
		return err
	}
	if err := WriteFrame(c, first); err != nil {
		return err
	}
	closed := make(chan error, 1)
	go func() {
		_, err := ReadFrame(c)
		if errors.Is(err, io.EOF) {
			err = nil
		} else if err == nil {
			err = errors.New("events channel is one-way: the client sent a frame after hello")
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
	ch   chan []byte
	gone bool
}

// Publish — событие всем подключённым клиентам канала events.
func (s *Server) Publish(event string, data any) error {
	b, err := encodeEvent(event, data)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.subs {
		if sub.gone {
			continue
		}
		select {
		case sub.ch <- b:
		default:
			sub.gone = true
			close(sub.ch)
			s.log.Log(engine.LevelWarn, fmt.Sprintf("events: a client does not read, its connection is closed (%d events queued)", eventQueue))
		}
	}
	return nil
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

// handshake — первый кадр, проверка клиента, затем hello. Порядок намеренный: клиент, которого служба не приняла,
// не узнаёт даже версий (ответ — только ipc_client_rejected).
func (s *Server) handshake(c Conn, verify VerifyFunc) error {
	if err := c.SetReadDeadline(time.Now().Add(s.hello)); err != nil {
		return fmt.Errorf("hello deadline: %w", err)
	}
	body, err := ReadFrame(c)
	if err != nil {
		var fe *Error
		if errors.As(err, &fe) {
			return errors.Join(fe, s.reply(c, 0, nil, fe))
		}
		return fmt.Errorf("no hello within %s: %w", s.hello, err)
	}
	req, rerr := decodeRequest(body)
	if verr := verify(); verr != nil {
		werr := s.reply(c, req.ID, nil, errorf(CodeClientRejected, "the vpn service did not accept this client"))
		return &RejectedError{Reason: verr, ReplyErr: werr}
	}
	if rerr != nil {
		return errors.Join(rerr, s.reply(c, req.ID, nil, rerr))
	}
	if req.Method != MethodHello {
		e := errorf(CodeHelloRequired, "the first message is %q, not hello", req.Method)
		return errors.Join(e, s.reply(c, req.ID, nil, e))
	}
	var p HelloParams
	if err := strictDecode(req.Params, &p); err != nil {
		e := errorf(CodeFrameInvalid, "hello params: %v", err)
		return errors.Join(e, s.reply(c, req.ID, nil, e))
	}
	if p.Protocol != ProtocolVersion {
		e := errorf(CodeVersionMismatch, "client protocol %d, service protocol %d (client build %q, service build %q)",
			p.Protocol, ProtocolVersion, p.Build, s.build)
		return errors.Join(e, s.reply(c, req.ID, nil, e))
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear hello deadline: %w", err)
	}
	s.log.Log(engine.LevelInfo, fmt.Sprintf("ipc: client build %q connected (protocol %d)", redact.Line(p.Build), p.Protocol))
	return s.reply(c, req.ID, HelloResult{Protocol: ProtocolVersion, Build: s.build, Core: coreinfo.Version, Signed: s.signed}, nil)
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

// decodeRequest — запрос строго: незнакомое поле, нет method — ipc_frame_invalid. id возвращается, если разобрался, —
// для ответа с тем же id.
func decodeRequest(body []byte) (Request, *Error) {
	var req Request
	if err := strictDecode(body, &req); err != nil {
		var probe struct {
			ID uint64 `json:"id"`
		}
		if json.Unmarshal(body, &probe) == nil {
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
