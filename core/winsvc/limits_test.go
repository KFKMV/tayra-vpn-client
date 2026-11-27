package winsvc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/service"
)

// headerConn — соединение, которое шлёт только заголовок кадра с длиной n и запоминает, сколько байт у него просили
// прочитать за раз (большой буфер под тело был бы виден здесь) и что ответила служба.
type headerConn struct {
	hdr      []byte
	mu       sync.Mutex
	maxRead  int
	reads    int
	written  bytes.Buffer
	closed   bool
	deadline time.Time
}

func newHeaderConn(n uint32) *headerConn {
	return &headerConn{hdr: binary.LittleEndian.AppendUint32(nil, n)}
}

func (c *headerConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	c.maxRead = max(c.maxRead, len(p))
	if len(c.hdr) == 0 {
		// Тела нет: клиент объявил длину и ждёт. Служба не должна сюда дойти.
		return 0, errors.New("body read: the service tried to read the body")
	}
	n := copy(p, c.hdr)
	c.hdr = c.hdr[n:]
	return n, nil
}

func (c *headerConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.Write(p)
}

func (c *headerConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *headerConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *headerConn) response(t *testing.T) Response {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := ReadFrame(bytes.NewReader(c.written.Bytes()))
	if err != nil {
		t.Fatalf("service response: %v", err)
	}
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestOversizedHelloNotAllocated — первый кадр объявляет почти 4 ГиБ (или чуть больше MaxHelloFrame): служба читает
// только 4 байта заголовка, проверяет клиента, отвечает ipc_frame_too_large и закрывает соединение — тело не читается,
// память под него не берётся (буфер чтения не больше 4 байт, рост кучи — меньше 1 МиБ, бюджет пуст). Отклонённый
// клиент — ipc_client_rejected, тоже без чтения тела (аудит 03.11.2026: до проверки клиента служба выделяла до 16 МиБ
// на соединение).
func TestOversizedHelloNotAllocated(t *testing.T) {
	for _, tc := range []struct {
		n      uint32
		verify VerifyFunc
		code   string
	}{
		{0xfffffff0, accept, CodeFrameTooLarge},
		{MaxHelloFrame + 1, accept, CodeFrameTooLarge},
		{0xfffffff0, func() (Caller, error) { return Caller{}, errors.New("not Tayra.exe") }, CodeClientRejected},
	} {
		s, _ := newTestServer(t)
		c := newHeaderConn(tc.n)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		err := s.ServeCmd(context.Background(), c, tc.verify)
		runtime.ReadMemStats(&after)
		if errCode(err) != tc.code && !strings.Contains(fmt.Sprint(err), tc.code) {
			t.Errorf("length %d: serve %v, want %s", tc.n, err, tc.code)
		}
		if r := c.response(t); r.Error == nil || r.Error.Code != tc.code {
			t.Errorf("length %d: response %+v, want %s", tc.n, r, tc.code)
		}
		if c.maxRead > 4 || !c.closed {
			t.Errorf("length %d: largest read %d bytes (want 4, header only), closed %t", tc.n, c.maxRead, c.closed)
		}
		if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
			t.Errorf("length %d: %d bytes allocated while refusing the frame", tc.n, grown)
		}
		if used := s.budget.inUse(); used != 0 {
			t.Errorf("length %d: %d bytes of the budget left in use", tc.n, used)
		}
	}
}

// TestEventsClientFrameNotRead — кадр клиента в канале событий после hello: служба читает только заголовок (даже если
// он объявляет 4 ГиБ) и закрывает соединение со строкой о длине.
func TestEventsClientFrameNotRead(t *testing.T) {
	s, _ := newTestServer(t)
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.ServeEvents(context.Background(), a, accept) }()
	t.Cleanup(func() { b.Close() })
	c := &client{t: t, c: b}
	c.hello()
	if _, err := ReadFrame(b); err != nil { // первое событие status
		t.Fatal(err)
	}
	go b.Write([]byte{0xf0, 0xff, 0xff, 0xff}) // итог — ошибка ServeEvents
	if err := wait(t, done); err == nil || !strings.Contains(err.Error(), "4294967280 bytes after hello (not read)") {
		t.Fatalf("serve events: %v", err)
	}
}

// TestRequestLimitPerMethod — запрос больше предела своего метода (status с параметрами больше MaxRequestFrame) —
// ipc_frame_too_large, соединение живо (тело прочитано, поток цел); feed.start такого же размера проходит; заголовок
// больше самого большого предела — отказ и закрытие (TestFrameTooLargeCloses).
func TestRequestLimitPerMethod(t *testing.T) {
	s, _ := newTestServer(t)
	s.Handle(MethodFeedStart, func(context.Context, json.RawMessage) (any, error) { return map[string]bool{"ok": true}, nil })
	c, _ := serveCmd(t, s, accept)
	c.hello()
	pad := strings.Repeat("a", MaxRequestFrame)
	id := c.send(MethodStatus, map[string]string{"pad": pad})
	if r := c.recv(); r.ID != id || r.Error == nil || r.Error.Code != CodeFrameTooLarge ||
		!strings.Contains(r.Error.Message, fmt.Sprintf("limit %d", MaxRequestFrame)) {
		t.Fatalf("oversized status: %+v", r)
	}
	if r := c.call(MethodStatus, nil); r.Error != nil {
		t.Fatalf("status after the refusal: %+v", r)
	}
	big := strings.Repeat("a", 1<<20)
	if r := c.call(MethodFeedStart, map[string]string{"feed": big}); r.Error != nil || string(r.Result) != `{"ok":true}` {
		t.Fatalf("feed.start of 1 MiB: %+v", r)
	}
	budgetEmpty(t, s)
}

// TestStartFeedFrameFitsFeed — предел feed.start вмещает самую большую стартовую ленту (MaxStartFeedBytes) в base64 с
// подписью, сроком и JSON запроса; бюджет вмещает два самых больших запроса сразу, кадр службы — ответ с этой лентой.
func TestStartFeedFrameFitsFeed(t *testing.T) {
	sig := strings.Repeat("s", 86) // подпись Ed25519 в base64url без «=»
	req, err := json.Marshal(Request{ID: 1 << 53, Method: MethodFeedStart, Params: mustJSON(t, FeedStartParams{
		Feed: strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxStartFeedBytes)), Expires: 1 << 40, Sig: sig})})
	if err != nil {
		t.Fatal(err)
	}
	if len(req) > MaxStartFeedFrame || RequestBudget < 2*MaxStartFeedFrame || MaxStartFeedFrame > MaxFrame ||
		MaxStartFeedBytes > service.FeedMaxBytes {
		t.Fatalf("feed.start limit %d, largest request %d; budget %d, service frame %d, start feed %d, service feed %d",
			MaxStartFeedFrame, len(req), RequestBudget, MaxFrame, MaxStartFeedBytes, service.FeedMaxBytes)
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestOversizedStartFeedNotAllocated — после hello заголовок объявляет запрос на байт больше MaxStartFeedFrame (или
// почти 4 ГиБ): служба читает только заголовок, отвечает ipc_frame_too_large с пределом и закрывает соединение — память
// под тело не берётся (самое большое чтение — тело hello, рост кучи меньше 1 МиБ, бюджет пуст).
func TestOversizedStartFeedNotAllocated(t *testing.T) {
	hello := mustJSON(t, Request{ID: 1, Method: MethodHello, Params: mustJSON(t, HelloParams{Protocol: ProtocolVersion, Build: "t"})})
	for _, n := range []uint32{MaxStartFeedFrame + 1, 0xfffffff0} {
		s, _ := newTestServer(t)
		var in bytes.Buffer
		if err := WriteFrame(&in, hello); err != nil {
			t.Fatal(err)
		}
		c := &headerConn{hdr: binary.LittleEndian.AppendUint32(in.Bytes(), n)}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		err := s.ServeCmd(context.Background(), c, accept)
		runtime.ReadMemStats(&after)
		if errCode(err) != CodeFrameTooLarge {
			t.Errorf("length %d: serve %v, want %s", n, err, CodeFrameTooLarge)
		}
		out := bytes.NewReader(c.written.Bytes())
		var rs []Response
		for {
			b, err := ReadFrame(out)
			if err != nil {
				break
			}
			var r Response
			if err := json.Unmarshal(b, &r); err != nil {
				t.Fatal(err)
			}
			rs = append(rs, r)
		}
		if len(rs) != 2 || rs[0].Error != nil || rs[1].Error == nil || rs[1].Error.Code != CodeFrameTooLarge ||
			!strings.Contains(rs[1].Error.Message, fmt.Sprintf("limit %d", MaxStartFeedFrame)) {
			t.Errorf("length %d: responses %+v", n, rs)
		}
		if c.maxRead > len(hello) || !c.closed {
			t.Errorf("length %d: largest read %d bytes (the hello body is %d), closed %t", n, c.maxRead, len(hello), c.closed)
		}
		if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
			t.Errorf("length %d: %d bytes allocated while refusing the frame", n, grown)
		}
		if used := s.budget.inUse(); used != 0 {
			t.Errorf("length %d: %d bytes of the budget left in use", n, used)
		}
	}
}

// TestRequestBudget — общий бюджет: пока одно соединение держит память под тело, которое не пришло, другому не
// хватает — ipc_frame_too_large («no memory») и закрытие, тело не читается. Тело не пришло за bodyTimeout — первое
// соединение закрыто, память вернулась, новое соединение (интерфейс переподключился) работает как обычно.
func TestRequestBudget(t *testing.T) {
	s, _ := newTestServer(t)
	s.budget = newFrameBudget(MaxRequestFrame + 1024)
	s.bodyTimeout = 300 * time.Millisecond

	a, doneA := serveCmd(t, s, accept)
	a.hello()
	go a.c.Write(binary.LittleEndian.AppendUint32(nil, MaxRequestFrame)) // тело так и не придёт; итог записи не нужен
	deadline := time.Now().Add(5 * time.Second)
	for s.budget.inUse() < MaxRequestFrame {
		if time.Now().After(deadline) {
			t.Fatalf("the first connection did not take the budget: %d", s.budget.inUse())
		}
		time.Sleep(5 * time.Millisecond)
	}

	b, doneB := serveCmd(t, s, accept)
	b.hello()
	b.sendAsync(MethodStatus, map[string]string{"pad": strings.Repeat("b", 2048)})
	if r := b.recv(); r.Error == nil || r.Error.Code != CodeFrameTooLarge || !strings.Contains(r.Error.Message, "no memory") {
		t.Fatalf("second connection: %+v", r)
	}
	if err := wait(t, doneB); errCode(err) != CodeFrameTooLarge {
		t.Fatalf("second connection serve: %v", err)
	}

	if err := wait(t, doneA); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first connection serve: %v", err)
	}
	budgetEmpty(t, s)
	c, doneC := serveCmd(t, s, accept)
	c.hello()
	if r := c.call(MethodStatus, nil); r.Error != nil {
		t.Fatalf("reconnect: %+v", r)
	}
	if err := c.c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := wait(t, doneC); err != nil {
		t.Fatalf("reconnect serve: %v", err)
	}
}

// TestParallelCmdAndEvents — интерфейс держит канал событий и параллельно открывает и закрывает соединения команд
// (как при переподключении): все hello и status проходят, события доходят, бюджет после всех соединений пуст.
func TestParallelCmdAndEvents(t *testing.T) {
	s, _ := newTestServer(t)
	ea, eb := net.Pipe()
	eventsDone := make(chan error, 1)
	go func() { eventsDone <- s.ServeEvents(context.Background(), ea, accept) }()
	ev := &client{t: t, c: eb}
	ev.hello()
	if _, err := ReadFrame(eb); err != nil {
		t.Fatal(err)
	}
	events := make(chan error, 1)
	go func() {
		for range 20 {
			if _, err := ReadFrame(eb); err != nil {
				events <- err
				return
			}
		}
		events <- nil
	}()

	const workers, rounds = 6, 5
	errs := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range rounds {
				errs <- cmdRound(s, uint64(w*100+r))
			}
		}()
	}
	for i := range 20 {
		if err := s.Publish(EventStatus, map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	select {
	case err := <-events:
		if err != nil {
			t.Fatalf("events: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("events did not arrive")
	}
	if err := eb.Close(); err != nil {
		t.Fatal(err)
	}
	if err := wait(t, eventsDone); err != nil && !isAlreadyClosed(err) {
		t.Fatalf("events serve: %v", err)
	}
	budgetEmpty(t, s)
}

// cmdRound — одно соединение команд без testing.T (идёт из горутин): hello, status, закрытие.
func cmdRound(s *Server, id uint64) error {
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.ServeCmd(context.Background(), a, accept) }()
	defer b.Close() // соединение уже закрыто ниже или сервером
	call := func(method string, params any) (Response, error) {
		raw, err := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
		if err != nil {
			return Response{}, err
		}
		if err := WriteFrame(b, raw); err != nil {
			return Response{}, err
		}
		if err := b.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return Response{}, err
		}
		body, err := ReadFrame(b)
		if err != nil {
			return Response{}, err
		}
		var r Response
		return r, json.Unmarshal(body, &r)
	}
	if r, err := call(MethodHello, HelloParams{Protocol: ProtocolVersion, Build: "0.1.20+21"}); err != nil || r.Error != nil {
		return fmt.Errorf("round %d hello: %+v, %v", id, r, err)
	}
	if r, err := call(MethodStatus, nil); err != nil || r.Error != nil || r.ID != id {
		return fmt.Errorf("round %d status: %+v, %v", id, r, err)
	}
	if err := b.Close(); err != nil {
		return err
	}
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("round %d serve: %w", id, err)
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("round %d: server did not finish", id)
	}
	return nil
}

// budgetEmpty — бюджет вернулся весь: память запроса служба отдаёт сразу после ответа, поэтому клиент мог получить
// ответ чуть раньше — ждём до 5 с.
func budgetEmpty(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.budget.inUse() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes of the budget left in use", s.budget.inUse())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
