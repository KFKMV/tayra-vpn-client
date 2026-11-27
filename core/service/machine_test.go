package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

type memLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *memLog) Log(level, msg string) {
	l.mu.Lock()
	l.lines = append(l.lines, level+" "+msg)
	l.mu.Unlock()
}

func (l *memLog) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines, func(x string) bool { return strings.Contains(x, s) })
}

// fakeRunner — туннель и kill switch в памяти: probe — какие входы отвечают; calls — вызовы по порядку.
type fakeRunner struct {
	mu       sync.Mutex
	calls    []string
	answers  map[string]bool
	startErr map[string]error
	leftover bool
	network  bool
	ks       string
	holdErr  error
	// probeGate — замер ждёт закрытия канала (лента приходит во время замера).
	probeGate chan struct{}
	// stale — ответ RestartNeeded: причина поднять туннель заново после смены сети ("" — туннель годится).
	stale string
}

func (r *fakeRunner) call(s string) {
	r.mu.Lock()
	r.calls = append(r.calls, s)
	r.mu.Unlock()
}

func (r *fakeRunner) Start(_ context.Context, _ []byte, key string) error {
	r.call("start " + key)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ks = "on"
	return r.startErr[key]
}
func (r *fakeRunner) Hold([]byte) error {
	r.call("hold")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ks = "holding"
	return r.holdErr
}
func (r *fakeRunner) Select(key string) error { r.call("select " + key); return nil }
func (r *fakeRunner) Probe(_ context.Context, key string) error {
	r.call("probe " + key)
	r.mu.Lock()
	gate := r.probeGate
	r.mu.Unlock()
	if gate != nil {
		<-gate
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.answers[key] {
		return nil
	}
	return coreerr.New(coreerr.ProbeFailed, "no answer")
}
func (r *fakeRunner) Stop(hold bool) error {
	r.call(map[bool]string{true: "stop hold", false: "stop"}[hold])
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ks = map[bool]string{true: "holding", false: "off"}[hold]
	return nil
}
func (r *fakeRunner) Leftover() (bool, error) { return r.leftover, nil }
func (r *fakeRunner) NetworkUp() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.network
}

func (r *fakeRunner) RestartNeeded(context.Context) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stale != "" {
		r.calls = append(r.calls, "restart needed")
	}
	return r.stale
}

func (r *fakeRunner) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

type fakeFeeds struct {
	body []byte
	err  error
	n    int
}

func (f *fakeFeeds) Fetch(context.Context, Source, string) ([]byte, string, error) {
	f.n++
	return f.body, "etag-1", f.err
}

// testFeed — образец ленты (contract/native-v1) с местом DE и протоколом «Авто»: кандидаты — все входы de-1, которые
// сборка запускает, по порядку ленты.
func testFeed(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-awg-peer.json"))
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	root["choice"].(map[string]any)["protocol"] = "auto"
	for _, n := range root["nodes"].([]any) {
		node := n.(map[string]any)
		if node["name"] != "de-1" {
			continue
		}
		for _, e := range node["endpoints"].([]any) {
			e.(map[string]any)["choice_protocol"] = true
		}
	}
	out, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type harness struct {
	m     *Machine
	run   *fakeRunner
	feeds *fakeFeeds
	store *MemStore
	log   *memLog
	mu    sync.Mutex
	seen  []Status
}

func newHarness(t *testing.T, withSource bool) *harness {
	t.Helper()
	h := &harness{run: &fakeRunner{answers: map[string]bool{}, startErr: map[string]error{}, network: true},
		feeds: &fakeFeeds{body: testFeed(t)}, store: &MemStore{}, log: &memLog{}}
	if withSource {
		if err := h.store.Save(StoreSource, []byte(`{"feed_url":"https://panel.example/sub/token/native"}`)); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Defaults()
	cfg.NetworkSettle, cfg.NetworkWait, cfg.ConnectFeedWait = time.Millisecond, 50*time.Millisecond, time.Second
	cfg.BootNetworkWait = 1500 * time.Millisecond
	cfg.BootRetryFirst, cfg.BootRetryMax = 40*time.Millisecond, 100*time.Millisecond
	h.m = New(cfg, h.log, h.store, h.feeds, h.run, func(s Status) {
		h.mu.Lock()
		h.seen = append(h.seen, s)
		h.mu.Unlock()
	})
	go h.m.Run()
	t.Cleanup(h.m.Close)
	return h
}

// wait — состояние want (и проверка f) за 5 с.
func (h *harness) wait(t *testing.T, want string) Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := h.m.Status(); s.State == want {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("state %s not reached: %+v; calls %v; log %v", want, h.m.Status(), h.run.got(), h.log.lines)
	return Status{}
}

func TestConnectFirstAnswers(t *testing.T) {
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	s := h.wait(t, StateConnected)
	if s.Current != "de-1/vless-reality" || s.KillSwitch != KillSwitchOn || s.ConnectedSinceMillis == 0 || len(s.Variants) == 0 {
		t.Fatalf("status %+v", s)
	}
	if got := h.run.got(); !slices.Equal(got, []string{"start de-1/vless-reality", "probe de-1/vless-reality"}) {
		t.Fatalf("calls %v", got)
	}
	if _, err := h.store.Load(StoreIntent); err != nil {
		t.Fatal("intent is not saved")
	}
	if _, err := h.store.Load(StoreFeed); err != nil {
		t.Fatal("feed is not saved")
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "panel.example") || strings.Contains(string(b), "token") {
		t.Fatalf("status leaks the feed url: %s", b)
	}
	if err := h.m.Disconnect(); err != nil {
		t.Fatal(err)
	}
	s = h.wait(t, StateDisconnected)
	if s.KillSwitch != KillSwitchOff || h.run.got()[2] != "stop" {
		t.Fatalf("after disconnect %+v, calls %v", s, h.run.got())
	}
	if _, err := h.store.Load(StoreIntent); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("intent is not cleared")
	}
}

func TestConnectNextAnswers(t *testing.T) {
	h := newHarness(t, true)
	// Первый кандидат не стартует (адрес не разрешился) — туннель со вторым; второй не отвечает — замер первого.
	h.run.answers["de-1/vless-reality"] = true
	h.run.startErr["de-1/vless-reality"] = coreerr.New(coreerr.EndpointNotFound, "node_resolve_failed")
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	s := h.wait(t, StateConnected)
	want := []string{"start de-1/vless-reality", "start de-1/vless-xhttp", "probe de-1/vless-xhttp", "select de-1/vless-reality",
		"probe de-1/vless-reality"}
	if s.Current != "de-1/vless-reality" || !slices.Equal(h.run.got(), want) {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
}

func TestConnectNoneAnswers(t *testing.T) {
	h := newHarness(t, true)
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	s := h.wait(t, StateFailed)
	// Место выбрано (DE), протокол «Авто»: служба в другую страну не уходит.
	if s.ErrorCode != CodePlaceNotResponding || s.KillSwitch != KillSwitchOff || h.run.got()[len(h.run.got())-1] != "stop" {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
}

func TestConnectWithoutSource(t *testing.T) {
	h := newHarness(t, false)
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	if s := h.wait(t, StateFailed); s.ErrorCode != CodeFeedSourceMissing {
		t.Fatalf("status %+v", s)
	}
}

func TestConnectSavedFeed(t *testing.T) {
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	saved, _ := json.Marshal(savedFeed{Body: h.feeds.body, ETag: "e", FetchedAt: time.Now()})
	if err := h.store.Save(StoreFeed, saved); err != nil {
		t.Fatal(err)
	}
	h.feeds.body, h.feeds.err = nil, codeErr("http_503", "down")
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateConnected)
	if !h.log.has("feed not refreshed before connecting (http_503): using the saved one") {
		t.Fatalf("fallback is not logged: %v", h.log.lines)
	}
}

func TestReconnect(t *testing.T) {
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	first := h.wait(t, StateConnected)
	// Новая сеть: текущий не отвечает, отвечает следующий — смена входа без перезапуска туннеля.
	h.run.mu.Lock()
	h.run.answers = map[string]bool{"de-1/vless-xhttp": true}
	h.run.calls = nil
	h.run.mu.Unlock()
	if err := h.m.NetworkChanged("network changed"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	s := h.wait(t, StateConnected)
	if s.Current != "de-1/vless-xhttp" || s.ConnectedSinceMillis != first.ConnectedSinceMillis || slices.Contains(h.run.got(), "stop hold") {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
	// Ни один не отвечает и после нового туннеля — отказ, kill switch держит.
	h.run.mu.Lock()
	h.run.answers = map[string]bool{}
	h.run.mu.Unlock()
	if err := h.m.NetworkChanged("resume"); err != nil {
		t.Fatal(err)
	}
	s = h.wait(t, StateFailed)
	if s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldConnectionLost || !slices.Contains(h.run.got(), "stop hold") {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
	// «Отключить» снимает kill switch.
	if err := h.m.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if s := h.wait(t, StateDisconnected); s.KillSwitch != KillSwitchOff {
		t.Fatalf("status %+v", s)
	}
}

// TestReconnectRestartNeeded — после смены сети конфиг туннеля от неё устарел (IPv6 мимо туннеля появился или пропал:
// шлюз IPv6 другой): туннель — заново с удержанием kill switch, без замера старого туннеля; причина — в журнале.
func TestReconnectRestartNeeded(t *testing.T) {
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	first := h.wait(t, StateConnected)
	h.run.mu.Lock()
	h.run.calls, h.run.stale = nil, "ipv6 outside the tunnel changed"
	h.run.mu.Unlock()
	if err := h.m.NetworkChanged("network changed"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	s := h.wait(t, StateConnected)
	want := []string{"restart needed", "stop hold", "start de-1/vless-reality", "probe de-1/vless-reality"}
	if got := h.run.got(); !slices.Equal(got, want) || s.Current != "de-1/vless-reality" || s.ConnectedSinceMillis != first.ConnectedSinceMillis {
		t.Fatalf("status %+v, calls %v, want %v", s, got, want)
	}
	if !h.log.has("network changed: ipv6 outside the tunnel changed: starting the tunnel again") {
		t.Fatalf("restart reason is not logged: %v", h.log.lines)
	}
}

func TestReconnectNoNetwork(t *testing.T) {
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateConnected)
	h.run.mu.Lock()
	h.run.network = false
	h.run.mu.Unlock()
	if err := h.m.NetworkChanged("network lost"); err != nil {
		t.Fatal(err)
	}
	if s := h.wait(t, StateFailed); s.ErrorCode != CodeNetworkUnavailable || s.KillSwitch != KillSwitchHolding {
		t.Fatalf("status %+v", s)
	}
}

func TestRestore(t *testing.T) {
	// Служба упала с подключённым VPN: kill switch держит, служба подключается снова.
	h := newHarness(t, true)
	h.run.leftover = true
	h.run.answers["de-1/vless-reality"] = true
	if err := h.store.Save(StoreIntent, []byte("connected")); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Restore(false); err != nil {
		t.Fatal(err)
	}
	if s := h.wait(t, StateConnected); s.KillSwitch != KillSwitchOn {
		t.Fatalf("status %+v", s)
	}
	h.mu.Lock()
	holding := slices.ContainsFunc(h.seen, func(s Status) bool { return s.KillSwitchReason == HoldServiceRestarted })
	h.mu.Unlock()
	if !holding {
		t.Fatal("service_restarted holding is not reported")
	}

	// Подключиться не вышло — отказ, kill switch держит.
	h2 := newHarness(t, true)
	h2.run.leftover = true
	if err := h2.store.Save(StoreIntent, []byte("connected")); err != nil {
		t.Fatal(err)
	}
	if err := h2.m.Restore(false); err != nil {
		t.Fatal(err)
	}
	if s := h2.wait(t, StateFailed); s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldServiceRestarted {
		t.Fatalf("status %+v", s)
	}

	// Фильтры остались, а VPN отключали — снимаются.
	h3 := newHarness(t, true)
	h3.run.leftover = true
	if err := h3.m.Restore(false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(h3.run.got(), "stop") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s := h3.wait(t, StateDisconnected); s.KillSwitch != KillSwitchOff || !slices.Contains(h3.run.got(), "stop") {
		t.Fatalf("status %+v, calls %v", s, h3.run.got())
	}
}

func TestSourceValidate(t *testing.T) {
	for _, bad := range []string{"", "http://panel.example/x", "https://", "https://u:p@panel.example/x", "https://panel.example/x#f", "ftp://x"} {
		if err := (Source{FeedURL: bad}).Validate(); Code(err) != CodeFeedSourceInvalid {
			t.Errorf("%q: %v", bad, err)
		} else if strings.Contains(err.Error(), "panel.example") {
			t.Errorf("error text has the url: %v", err)
		}
	}
	if err := (Source{FeedURL: "https://panel.example/sub/t/native"}).Validate(); err != nil {
		t.Error(err)
	}
}

// TestRefreshFeed — лента для экранов (feed.refresh, feed.state): без адреса — код в ответе, а не ошибка; новая лента —
// сохраняется, номер ленты растёт, варианты в состоянии (VPN не подключён); отказ панели — сохранённая с кодом;
// device.clear — ленты нет, номер снова растёт.
func TestRefreshFeed(t *testing.T) {
	h := newHarness(t, false)
	v, err := h.m.RefreshFeed(context.Background())
	if err != nil || v.ErrorCode != CodeFeedSourceMissing || v.Body != nil || h.feeds.n != 0 {
		t.Fatalf("without a source: %+v, %v, %d requests", v, err, h.feeds.n)
	}
	if err := h.m.SetSource(Source{FeedURL: "https://panel.example/sub/token/native"}); err != nil {
		t.Fatal(err)
	}
	v, err = h.m.RefreshFeed(context.Background())
	if err != nil || v.ErrorCode != "" || v.FromCache || string(v.Body) != string(h.feeds.body) || v.ETag != "etag-1" || v.FetchedAtMillis == 0 {
		t.Fatalf("new feed: %+v, %v", v.ErrorCode, err)
	}
	st := h.m.Status()
	if st.FeedRev != 1 || len(st.Variants) == 0 || !st.PlacePinned {
		t.Fatalf("status after a new feed: rev %d, %d variants, place pinned %t", st.FeedRev, len(st.Variants), st.PlacePinned)
	}
	h.feeds.body, h.feeds.err = nil, codeErr("http_503", "down")
	v, err = h.m.RefreshFeed(context.Background())
	if err != nil || v.ErrorCode != "http_503" || !v.FromCache || v.Body == nil {
		t.Fatalf("panel down: %+v, %v", v.ErrorCode, err)
	}
	if f := h.m.Feed(); f.ErrorCode != "http_503" || !f.FromCache || f.Body == nil {
		t.Fatalf("feed state after a failed request: %+v", f.ErrorCode)
	}
	if h.m.Status().FeedRev != 1 {
		t.Fatal("a failed request changed the feed number")
	}
	if !h.log.has("feed refresh failed (http_503), the saved feed stays") {
		t.Fatalf("failure is not logged: %v", h.log.lines)
	}
	if err := h.m.ClearSource(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.m.Status().FeedRev != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f := h.m.Feed(); f.Body != nil || f.ErrorCode != "" || h.m.Status().FeedRev != 2 {
		t.Fatalf("after device.clear: %+v, rev %d", f, h.m.Status().FeedRev)
	}
	b, _ := json.Marshal(h.m.Status())
	if strings.Contains(string(b), "token") {
		t.Fatalf("status leaks the feed url: %s", b)
	}
}
