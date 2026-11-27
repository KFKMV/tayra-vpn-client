package winsvc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/coreinfo"
	"github.com/kfkmv/android-vpn-client/core/service"
)

type memLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *memLog) Log(level, message string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, level+" "+message)
}

func (l *memLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func newTestServer(t *testing.T) (*Server, *memLog) {
	t.Helper()
	l := &memLog{}
	s, err := NewServer(ServerOptions{Log: l, Build: "test-build", HelloTimeout: time.Second, Access: NewOwner(&service.MemStore{}, l)})
	if err != nil {
		t.Fatal(err)
	}
	return s, l
}

// client — сторона интерфейса поверх net.Pipe.
type client struct {
	t  *testing.T
	c  net.Conn
	id uint64
}

func (c *client) send(method string, params any) uint64 {
	c.t.Helper()
	c.id++
	req := map[string]any{"id": c.id, "method": method}
	if params != nil {
		req["params"] = params
	}
	c.raw(req)
	return c.id
}

func (c *client) raw(v any) {
	c.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := WriteFrame(c.c, b); err != nil {
		c.t.Fatal(err)
	}
}

// sendAsync — запрос из отдельной горутины: запись в net.Pipe ждёт, пока сервер прочитает весь кадр, а служба читает
// у отклонённого клиента и в канале событий только заголовок и закрывает соединение. Итог записи проверяется ответом
// сервера и его ошибкой.
func (c *client) sendAsync(method string, params any) {
	c.t.Helper()
	c.id++
	req := map[string]any{"id": c.id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		c.t.Fatal(err)
	}
	go WriteFrame(c.c, b) // соединение закрывает сервер; итог — его ответ и ошибка ServeCmd
}

func (c *client) recv() Response {
	c.t.Helper()
	if err := c.c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.t.Fatal(err)
	}
	b, err := ReadFrame(c.c)
	if err != nil {
		c.t.Fatalf("read response: %v", err)
	}
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		c.t.Fatal(err)
	}
	return r
}

// call — запрос и ответ на него.
func (c *client) call(method string, params any) Response {
	c.t.Helper()
	id := c.send(method, params)
	r := c.recv()
	if r.ID != id {
		c.t.Fatalf("%s: response id %d, want %d", method, r.ID, id)
	}
	return r
}

func (c *client) hello() HelloResult {
	c.t.Helper()
	id := c.send(MethodHello, HelloParams{Protocol: ProtocolVersion, Build: "0.1.20+21"})
	r := c.recv()
	if r.ID != id || r.Error != nil {
		c.t.Fatalf("hello: %+v", r)
	}
	var h HelloResult
	if err := json.Unmarshal(r.Result, &h); err != nil {
		c.t.Fatal(err)
	}
	return h
}

// serveCmd — ServeCmd на одном конце net.Pipe, клиент — на другом; done — итог ServeCmd.
func serveCmd(t *testing.T, s *Server, verify VerifyFunc) (*client, <-chan error) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.ServeCmd(context.Background(), a, verify) }()
	t.Cleanup(func() { b.Close() }) // конец теста: соединение уже могло закрыться сервером
	return &client{t: t, c: b}, done
}

// Пользователи Windows в тестах: владелец устройства и второй пользователь того же компьютера.
const (
	userOwner = "S-1-5-21-1-2-3-1001"
	userOther = "S-1-5-21-1-2-3-1002"
)

func accept() (Caller, error) { return Caller{User: userOwner, Session: 1}, nil }

// acceptAs — клиент принят как c.
func acceptAs(c Caller) VerifyFunc { return func() (Caller, error) { return c, nil } }

func wait(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish")
		return nil
	}
}

// TestHelloAndStatus — hello: версия протокола, сборка службы и ядра, подписи нет; status: «не подключено» и движки
// сборки — тот же список, что engines() на Android (coreinfo.Engines).
func TestHelloAndStatus(t *testing.T) {
	s, l := newTestServer(t)
	c, done := serveCmd(t, s, accept)
	h := c.hello()
	if h.Protocol != ProtocolVersion || h.Build != "test-build" || h.Core != coreinfo.Version || h.Signed {
		t.Fatalf("hello result %+v", h)
	}
	id := c.send(MethodStatus, nil)
	r := c.recv()
	if r.ID != id || r.Error != nil {
		t.Fatalf("status: %+v", r)
	}
	var st Status
	if err := json.Unmarshal(r.Result, &st); err != nil {
		t.Fatal(err)
	}
	want, err := coreinfo.Engines()
	if err != nil {
		t.Fatal(err)
	}
	if st.State != service.StateDisconnected || st.Core != coreinfo.Version || st.Protocol != ProtocolVersion || len(st.Engines) != len(want) {
		t.Fatalf("status %+v", st)
	}
	for i, e := range st.Engines {
		if e.Name != want[i].Name || e.Version != want[i].Version || e.Built != want[i].Built {
			t.Errorf("engine %d: %+v, want %+v", i, e, want[i])
		}
	}
	if err := c.c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := wait(t, done); err != nil {
		t.Fatalf("client closed: %v", err)
	}
	if !strings.Contains(l.text(), `client build "0.1.20+21" connected`) {
		t.Errorf("log: %s", l.text())
	}
}

// TestVersionMismatch — другая версия протокола: ipc_version_mismatch с обеими версиями в тексте, соединение закрыто.
func TestVersionMismatch(t *testing.T) {
	s, _ := newTestServer(t)
	c, done := serveCmd(t, s, accept)
	c.send(MethodHello, HelloParams{Protocol: ProtocolVersion + 1, Build: "new"})
	r := c.recv()
	if r.Error == nil || r.Error.Code != CodeVersionMismatch || !strings.Contains(r.Error.Message, "client protocol 2, service protocol 1") {
		t.Fatalf("response %+v", r)
	}
	if err := wait(t, done); errCode(err) != CodeVersionMismatch {
		t.Fatalf("serve: %v", err)
	}
}

// TestClientRejected — проверка клиента отказала: только ipc_client_rejected (ни версий, ни сборки службы), причина —
// в ошибке ServeCmd для журнала службы, соединение закрыто. Проверка — после заголовка первого кадра, до чтения его
// тела.
func TestClientRejected(t *testing.T) {
	s, _ := newTestServer(t)
	c, done := serveCmd(t, s, func() (Caller, error) {
		return Caller{}, errors.New("client image \"evil.exe\" is not C:\\Tayra\\Tayra.exe")
	})
	c.sendAsync(MethodHello, HelloParams{Protocol: ProtocolVersion, Build: "x"})
	r := c.recv()
	if r.Error == nil || r.Error.Code != CodeClientRejected || r.Result != nil || strings.Contains(r.Error.Message, "test-build") {
		t.Fatalf("response %+v", r)
	}
	err := wait(t, done)
	var rej *RejectedError
	if !errors.As(err, &rej) || !strings.Contains(err.Error(), "evil.exe") {
		t.Fatalf("serve: %v", err)
	}
}

// TestHelloRequired — первым не hello — ipc_hello_required и закрытие; hello второй раз — та же ошибка, соединение живо.
func TestHelloRequired(t *testing.T) {
	s, _ := newTestServer(t)
	c, done := serveCmd(t, s, accept)
	c.send(MethodStatus, nil)
	if r := c.recv(); r.Error == nil || r.Error.Code != CodeHelloRequired {
		t.Fatalf("response %+v", r)
	}
	if err := wait(t, done); errCode(err) != CodeHelloRequired {
		t.Fatalf("serve: %v", err)
	}

	c, _ = serveCmd(t, s, accept)
	c.hello()
	c.send(MethodHello, HelloParams{Protocol: ProtocolVersion})
	if r := c.recv(); r.Error == nil || r.Error.Code != CodeHelloRequired {
		t.Fatalf("second hello %+v", r)
	}
	id := c.send(MethodStatus, nil)
	if r := c.recv(); r.ID != id || r.Error != nil {
		t.Fatalf("status after the second hello %+v", r)
	}
}

// TestBadRequests — незнакомый метод, незнакомое поле, не JSON: ошибка с кодом и тем же id, соединение живо.
func TestBadRequests(t *testing.T) {
	s, _ := newTestServer(t)
	c, _ := serveCmd(t, s, accept)
	c.hello()
	id := c.send("connect", nil)
	if r := c.recv(); r.ID != id || r.Error == nil || r.Error.Code != CodeMethodUnknown {
		t.Fatalf("unknown method %+v", r)
	}
	c.raw(map[string]any{"id": 42, "method": MethodStatus, "extra": true})
	if r := c.recv(); r.ID != 42 || r.Error == nil || r.Error.Code != CodeFrameInvalid {
		t.Fatalf("unknown field %+v", r)
	}
	if err := WriteFrame(c.c, []byte("not json")); err != nil {
		t.Fatal(err)
	}
	if r := c.recv(); r.Error == nil || r.Error.Code != CodeFrameInvalid {
		t.Fatalf("not json %+v", r)
	}
	id = c.send(MethodStatus, nil)
	if r := c.recv(); r.ID != id || r.Error != nil {
		t.Fatalf("status after bad requests %+v", r)
	}
}

// TestHelloStrict — у hello незнакомое поле — ipc_frame_invalid и закрытие (опечатка не становится значением по
// умолчанию).
func TestHelloStrict(t *testing.T) {
	s, _ := newTestServer(t)
	c, done := serveCmd(t, s, accept)
	c.send(MethodHello, map[string]any{"protocol": ProtocolVersion, "build": "x", "protocl": 1})
	if r := c.recv(); r.Error == nil || r.Error.Code != CodeFrameInvalid {
		t.Fatalf("response %+v", r)
	}
	if err := wait(t, done); errCode(err) != CodeFrameInvalid {
		t.Fatalf("serve: %v", err)
	}
}

// TestHelloTimeout — нет первого кадра за HelloTimeout — соединение закрыто с причиной.
func TestHelloTimeout(t *testing.T) {
	l := &memLog{}
	s, err := NewServer(ServerOptions{Log: l, Build: "b", HelloTimeout: 50 * time.Millisecond, Access: NewOwner(&service.MemStore{}, l)})
	if err != nil {
		t.Fatal(err)
	}
	_, done := serveCmd(t, s, accept)
	if err := wait(t, done); err == nil || !strings.Contains(err.Error(), "no hello within 50ms") {
		t.Fatalf("serve: %v", err)
	}
}

// TestFrameTooLargeCloses — длина кадра больше предела: ответ ipc_frame_too_large и закрытие (тело не читается).
func TestFrameTooLargeCloses(t *testing.T) {
	s, _ := newTestServer(t)
	c, done := serveCmd(t, s, accept)
	c.hello()
	go func() {
		// Заголовок с длиной больше предела; записи на net.Pipe ждут чтения — в отдельной горутине.
		c.c.Write([]byte{0xff, 0xff, 0xff, 0x7f}) // итог проверяется ответом сервера
	}()
	if r := c.recv(); r.Error == nil || r.Error.Code != CodeFrameTooLarge {
		t.Fatalf("response %+v", r)
	}
	if err := wait(t, done); errCode(err) != CodeFrameTooLarge {
		t.Fatalf("serve: %v", err)
	}
}

// TestHandlerErrors — паника обработчика — internal_error, служба жива; ошибка ядра — её код; ошибка без кода —
// internal_error и строка журнала.
func TestHandlerErrors(t *testing.T) {
	s, l := newTestServer(t)
	s.methods["boom"] = func(context.Context, json.RawMessage) (any, error) { panic("boom") }
	s.methods["core"] = func(context.Context, json.RawMessage) (any, error) {
		return nil, coreerr.New(coreerr.NotSupportedOnWindows, "tunnel")
	}
	s.methods["plain"] = func(context.Context, json.RawMessage) (any, error) { return nil, errors.New("disk full") }
	c, _ := serveCmd(t, s, accept)
	c.hello()
	for method, code := range map[string]string{"boom": CodeInternal, "core": coreerr.NotSupportedOnWindows, "plain": CodeInternal} {
		id := c.send(method, nil)
		if r := c.recv(); r.ID != id || r.Error == nil || r.Error.Code != code {
			t.Fatalf("%s: %+v", method, r)
		}
	}
	id := c.send(MethodStatus, nil)
	if r := c.recv(); r.ID != id || r.Error != nil {
		t.Fatalf("status after errors %+v", r)
	}
	if text := l.text(); !strings.Contains(text, "panic in method boom") || !strings.Contains(text, "disk full") {
		t.Errorf("log: %s", text)
	}
}

// TestEvents — канал events: hello, сразу событие status, затем Publish; кадр клиента после hello — закрытие.
func TestEvents(t *testing.T) {
	s, _ := newTestServer(t)
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.ServeEvents(context.Background(), a, accept) }()
	c := &client{t: t, c: b}
	c.hello()
	readEvent := func() Event {
		t.Helper()
		if err := b.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		f, err := ReadFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		var e Event
		if err := json.Unmarshal(f, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if e := readEvent(); e.Event != EventStatus || !strings.Contains(string(e.Data), `"state":"disconnected"`) {
		t.Fatalf("first event %+v", e)
	}
	// Publish доходит до подписчика; подписка появляется до первого события, так что событие не теряется.
	if err := s.Publish(EventStatus, map[string]string{"state": "connecting"}); err != nil {
		t.Fatal(err)
	}
	if e := readEvent(); e.Event != EventStatus || string(e.Data) != `{"state":"connecting"}` {
		t.Fatalf("published event %+v", e)
	}
	c.sendAsync(MethodStatus, nil)
	if err := wait(t, done); err == nil || !strings.Contains(err.Error(), "one-way") {
		t.Fatalf("serve events: %v", err)
	}
}

// TestCancelClosesConnection — остановка службы (ctx) закрывает и ждущие соединения.
func TestCancelClosesConnection(t *testing.T) {
	s, _ := newTestServer(t)
	a, b := net.Pipe()
	defer b.Close() // конец теста
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeCmd(ctx, a, accept) }()
	c := &client{t: t, c: b}
	c.hello()
	cancel()
	wait(t, done) // важно, что ServeCmd вышел; ошибка чтения закрытого соединения ожидаема
}

// methodsRunner — туннель службы для теста методов (туннеля нет, подключаться не нужно).
type methodsRunner struct{}

func (methodsRunner) Start(context.Context, []byte, string) error {
	return errors.New("not in this test")
}
func (methodsRunner) Hold([]byte) error                    { return nil }
func (methodsRunner) Select(string) error                  { return nil }
func (methodsRunner) Probe(context.Context, string) error  { return nil }
func (methodsRunner) Stop(bool) error                      { return nil }
func (methodsRunner) Leftover() (bool, error)              { return false, nil }
func (methodsRunner) NetworkUp() bool                      { return true }
func (methodsRunner) RestartNeeded(context.Context) string { return "" }

// TestVPNMethods — команды канала: device.set проверяет адрес (код службы feed_source_invalid, адреса в ответе нет),
// status говорит, что адрес есть (сам адрес — нет), connect без ленты кончается отказом с кодом в status, wg.key отдаёт
// открытый ключ, незнакомое поле параметров — ipc_frame_invalid.
func TestVPNMethods(t *testing.T) {
	s, l := newTestServer(t)
	m := service.New(service.Defaults(), l, &service.MemStore{}, service.Fetcher{}, methodsRunner{}, nil)
	s.SetVPN(m.Status)
	registerMethods(s, methodDeps{machine: m, keys: service.NewWGKeys(&service.MemStore{}, l), owner: s.access.(*Owner),
		ids: NewDeviceIDs(&service.MemStore{}, l, func() (string, error) { return "", nil }), logs: fakeLogs{},
		store: &service.MemStore{}, log: l})
	go m.Run()
	t.Cleanup(m.Close)
	c, _ := serveCmd(t, s, accept)
	c.hello()
	r := c.call(MethodDeviceSet, map[string]any{"feed_url": "http://panel.example/sub/secret/native"})
	if r.Error == nil || r.Error.Code != service.CodeFeedSourceInvalid || strings.Contains(r.Error.Message, "secret") {
		t.Fatalf("bad feed url: %+v", r.Error)
	}
	if r := c.call(MethodDeviceSet, map[string]any{"feed_url": "https://panel.example/sub/secret/native", "x": 1}); r.Error == nil || r.Error.Code != CodeFrameInvalid {
		t.Fatalf("unknown field: %+v", r.Error)
	}
	if r := c.call(MethodDeviceSet, map[string]any{"feed_url": "https://panel.example/sub/secret/native"}); r.Error != nil {
		t.Fatalf("device.set: %+v", r.Error)
	}
	r = c.call(MethodStatus, nil)
	if !strings.Contains(string(r.Result), `"feed_source":true`) || strings.Contains(string(r.Result), "secret") {
		t.Fatalf("status: %s", r.Result)
	}
	if r := c.call(MethodWGKey, map[string]any{"rotate": false}); r.Error != nil || !strings.Contains(string(r.Result), `"public_key":"`) {
		t.Fatalf("wg.key: %s %+v", r.Result, r.Error)
	}
	if r := c.call(MethodDeviceClear, nil); r.Error != nil {
		t.Fatalf("device.clear: %+v", r.Error)
	}
	if r := c.call(MethodConnect, nil); r.Error != nil {
		t.Fatalf("connect: %+v", r.Error)
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.Status().ErrorCode != service.CodeFeedSourceMissing && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st := m.Status(); st.State != service.StateFailed || st.ErrorCode != service.CodeFeedSourceMissing {
		t.Fatalf("connect without a source: %+v", st)
	}
}
