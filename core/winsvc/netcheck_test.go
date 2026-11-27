package winsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// TestClassifyDirect — итог проверки по шагам: нет маршрута, нет DNS, TCP закрыт ко всем хостам (полевой случай
// 07.11.2026: DNS и ping есть, TCP 443 — нет), закрыт только хост ленты, всё в порядке.
func TestClassifyDirect(t *testing.T) {
	ok := func(role string) targetResult { return targetResult{role: role} }
	noDNS := func(role string) targetResult { return targetResult{role: role, dnsErr: errors.New("no such host")} }
	noTCP := func(role string) targetResult {
		return targetResult{role: role, tcpErr: context.DeadlineExceeded, tcpKind: "timeout"}
	}
	for _, c := range []struct {
		name    string
		route   bool
		targets []targetResult
		want    string
	}{
		{"no route", false, nil, DirectNoNetwork},
		{"no route, targets ignored", false, []targetResult{ok(RoleFeedHost)}, DirectNoNetwork},
		{"no name resolves", true, []targetResult{noDNS(RoleFeedHost), noDNS(RoleProbeHost)}, DirectDNSFailed},
		{"no targets at all", true, nil, DirectDNSFailed},
		{"tcp closed to both", true, []targetResult{noTCP(RoleFeedHost), noTCP(RoleProbeHost)}, DirectTCPBlocked},
		{"tcp closed, the feed name does not resolve", true, []targetResult{noDNS(RoleFeedHost), noTCP(RoleProbeHost)}, DirectTCPBlocked},
		{"tcp closed, no device", true, []targetResult{noTCP(RoleProbeHost)}, DirectTCPBlocked},
		{"only the feed host is closed", true, []targetResult{noTCP(RoleFeedHost), ok(RoleProbeHost)}, DirectFeedUnreachable},
		{"the feed name is blocked", true, []targetResult{noDNS(RoleFeedHost), ok(RoleProbeHost)}, DirectFeedUnreachable},
		{"the feed host answers, the probe host does not", true, []targetResult{ok(RoleFeedHost), noTCP(RoleProbeHost)}, DirectOK},
		{"all fine", true, []targetResult{ok(RoleFeedHost), ok(RoleProbeHost)}, DirectOK},
		{"all fine, no device", true, []targetResult{ok(RoleProbeHost)}, DirectOK},
	} {
		if got := classifyDirect(c.route, c.targets); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// TestTCPKind — вид ошибки соединения без адресов.
func TestTCPKind(t *testing.T) {
	op := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, Err: os.NewSyscallError("connect", err)}
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{op(deniedErrnos[0]), "denied"},
		{op(refusedErrnos[0]), "refused"},
		{op(resetErrnos[0]), "reset"},
		{op(unreachableErrnos[0]), "unreachable"},
		{fmt.Errorf("dial: %w", context.DeadlineExceeded), "timeout"},
		{op(os.ErrDeadlineExceeded), "timeout"},
		{context.Canceled, "canceled"},
		{errors.New("something else"), "other"},
	} {
		if got := tcpKind(c.err); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
	}
}

// fakeProbes — шаги проверки: маршрут, DNS и TCP по хостам, ICMP, чужие фильтры; block — Dial ждёт отмены (проверка
// идёт, пока тест не начнёт подключение).
type fakeProbes struct {
	mu       sync.Mutex
	route    bool
	dnsFail  map[string]bool
	tcpFail  error
	blockers []Blocker
	block    chan struct{}
	dials    atomic.Int32
	started  chan struct{}
}

func (p *fakeProbes) Route() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return "Wi-Fi", p.route
}

func (p *fakeProbes) Lookup(_ context.Context, host string) ([]netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dnsFail[host] {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	// IPv6 первым: проверка берёт IPv4.
	return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.10")}, nil
}

func (p *fakeProbes) Dial(ctx context.Context, addr netip.AddrPort) error {
	p.dials.Add(1)
	if p.started != nil {
		select {
		case p.started <- struct{}{}:
		default:
		}
	}
	if p.block != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.block:
		}
	}
	if !addr.Addr().Is4() || addr.Port() != 443 {
		return fmt.Errorf("dial %s: not ipv4:443", addr)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tcpFail // одна на все хосты
}

func (p *fakeProbes) Ping(context.Context, netip.Addr) error { return nil }

func (p *fakeProbes) Blockers() ([]Blocker, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blockers, nil
}

// vpnState — состояние VPN для проверки (вместо автомата).
type vpnState struct {
	mu sync.Mutex
	st service.Status
}

func (v *vpnState) get() service.Status {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.st
}

func (v *vpnState) set(state, ks string) service.Status {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.st = service.Status{State: state, KillSwitch: ks}
	return v.st
}

func newChecker(t *testing.T, p *fakeProbes, v *vpnState, announced chan<- *DirectNet) (*DirectChecker, *memLog) {
	t.Helper()
	l := &memLog{}
	var c *DirectChecker
	c = NewDirectChecker(DirectCheckerOptions{Log: l, Probes: p, Status: v.get,
		Targets: func() []DirectTarget {
			return []DirectTarget{{Role: RoleFeedHost, Host: "panel.example.net", Port: 443},
				{Role: RoleProbeHost, Host: "www.gstatic.com", Port: 443}}
		},
		Announce: func() { announced <- c.Result() }, Delay: 10 * time.Millisecond, Recheck: 50 * time.Millisecond})
	t.Cleanup(c.Close)
	return c, l
}

func waitResult(t *testing.T, ch <-chan *DirectNet) *DirectNet {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no direct network check result")
		return nil
	}
}

// TestDirectCheckTCPBlocked — полевой случай: маршрут и DNS есть, TCP 443 закрыт (отказ фильтра) — tcp_blocked с
// именами provider других программ (не больше DirectMaxBlockers, без повторов); строка журнала — ролями, без имён
// хостов и адресов; повтор с тем же итогом — строкой debug, состояние заново не публикуется.
func TestDirectCheckTCPBlocked(t *testing.T) {
	p := &fakeProbes{route: true, tcpFail: &net.OpError{Op: "dial", Net: "tcp",
		Err: os.NewSyscallError("connect", deniedErrnos[0])},
		blockers: []Blocker{{Name: "NordVPN", Filters: 12}, {Name: "  Other\nVPN  ", Filters: 3}, {Name: "A", Filters: 1},
			{Name: "B", Filters: 1}, {Name: "C", Filters: 1}, {Name: "D", Filters: 1}}}
	v := &vpnState{}
	v.set(service.StateDisconnected, service.KillSwitchOff)
	ch := make(chan *DirectNet, 4)
	c, l := newChecker(t, p, v, ch)
	c.Trigger("service start")
	r := waitResult(t, ch)
	if r == nil || r.Result != DirectTCPBlocked || r.AtMillis == 0 {
		t.Fatalf("result %+v", r)
	}
	if want := []string{"NordVPN", "Other VPN", "A", "B", "C"}; !slices.Equal(r.Blockers, want) {
		t.Errorf("blockers %q, want %q", r.Blockers, want)
	}
	text := l.text()
	for _, want := range []string{"warn direct network check (service start): tcp_blocked: route Wi-Fi",
		"feed host: dns ok (", "tcp 443 ipv4 denied (", "probe host: dns ok (", "icmp to the probe host ok",
		"wfp block filters of other programs at connect: NordVPN (12), Other VPN (3), A (1)"} {
		if !strings.Contains(text, want) {
			t.Errorf("log has no %q:\n%s", want, text)
		}
	}
	for _, leak := range []string{"panel.example.net", "gstatic", "192.0.2.10", "2001:db8"} {
		if strings.Contains(text, leak) {
			t.Errorf("log has %q:\n%s", leak, text)
		}
	}
	// Повтор через Recheck: тот же итог — строка debug, без нового события.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(l.text(), engine.LevelDebug+" direct network check (recheck): tcp_blocked") {
		if time.Now().After(deadline) {
			t.Fatalf("no recheck:\n%s", l.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case r := <-ch:
		t.Fatalf("the same result is announced again: %+v", r)
	default:
	}
	// Фильтр снят (VPN другой программы подключился): повтор видит ok, событие — с новым итогом, повторов больше нет.
	p.mu.Lock()
	p.tcpFail, p.blockers = nil, nil
	p.mu.Unlock()
	if r := waitResult(t, ch); r.Result != DirectOK || len(r.Blockers) != 0 {
		t.Fatalf("after the filter is gone: %+v", r)
	}
	if !strings.Contains(l.text(), "info direct network check (recheck): ok: route Wi-Fi") {
		t.Errorf("no ok line:\n%s", l.text())
	}
}

// TestDirectCheckNotWhileConnected — проверка не идёт, пока VPN подключён, подключается или kill switch держит; начало
// подключения отменяет идущую проверку (её итог отбрасывается) и убирает прежний итог; отключение — новая проверка.
func TestDirectCheckNotWhileConnected(t *testing.T) {
	p := &fakeProbes{route: true}
	v := &vpnState{}
	v.set(service.StateConnected, service.KillSwitchOn)
	ch := make(chan *DirectNet, 4)
	c, l := newChecker(t, p, v, ch)
	c.Trigger("service start")
	c.Trigger("network changed")
	time.Sleep(100 * time.Millisecond)
	if n := p.dials.Load(); n != 0 {
		t.Fatalf("%d dials while the vpn is connected", n)
	}
	if !strings.Contains(l.text(), "not run while the vpn is on") {
		t.Errorf("no debug line:\n%s", l.text())
	}
	// Kill switch держит без туннеля (отказ подключения): свои фильтры закрывают интернет — тоже не проверяется.
	c.Observe(v.set(service.StateFailed, service.KillSwitchHolding))
	time.Sleep(100 * time.Millisecond)
	if n := p.dials.Load(); n != 0 {
		t.Fatalf("%d dials while the kill switch holds", n)
	}
	// Отключено: проверка идёт; подключение во время неё — отмена, итог отброшен.
	p.block, p.started = make(chan struct{}), make(chan struct{}, 1)
	c.Observe(v.set(service.StateDisconnected, service.KillSwitchOff))
	select {
	case <-p.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no check after disconnect")
	}
	c.Observe(v.set(service.StateConnecting, service.KillSwitchOn))
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(l.text(), "result dropped, the check was cancelled") {
		if time.Now().After(deadline) {
			t.Fatalf("the check is not cancelled:\n%s", l.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r := c.Result(); r != nil {
		t.Fatalf("result while connecting: %+v", r)
	}
	select {
	case r := <-ch:
		t.Fatalf("announced while connecting: %+v", r)
	default:
	}
	// Отключено снова: итог есть; подключение убирает его (устарел).
	close(p.block)
	c.Observe(v.set(service.StateDisconnected, service.KillSwitchOff))
	if r := waitResult(t, ch); r.Result != DirectOK {
		t.Fatalf("result after disconnect: %+v", r)
	}
	c.Observe(v.set(service.StateConnected, service.KillSwitchOn))
	if r := c.Result(); r != nil {
		t.Fatalf("result while connected: %+v", r)
	}
}

// TestDirectCheckNoNetworkAndDNS — нет маршрута — no_network без DNS и TCP; нет DNS — dns_failed со строкой о фильтрах.
func TestDirectCheckNoNetworkAndDNS(t *testing.T) {
	p := &fakeProbes{}
	v := &vpnState{}
	v.set(service.StateDisconnected, service.KillSwitchOff)
	ch := make(chan *DirectNet, 4)
	c, l := newChecker(t, p, v, ch)
	c.Trigger("network changed")
	if r := waitResult(t, ch); r.Result != DirectNoNetwork {
		t.Fatalf("no route: %+v", r)
	}
	if p.dials.Load() != 0 || !strings.Contains(l.text(), "no_network: no default route outside the tunnel") {
		t.Errorf("dials %d, log:\n%s", p.dials.Load(), l.text())
	}
	p.mu.Lock()
	p.route, p.dnsFail = true, map[string]bool{"panel.example.net": true, "www.gstatic.com": true}
	p.mu.Unlock()
	c.Trigger("network changed")
	if r := waitResult(t, ch); r.Result != DirectDNSFailed {
		t.Fatalf("no dns: %+v", r)
	}
	if !strings.Contains(l.text(), "feed host: dns not found (") || !strings.Contains(l.text(), "no wfp block filters of other programs") ||
		!strings.Contains(l.text(), "icmp not checked") {
		t.Errorf("log:\n%s", l.text())
	}
}

// TestDirectTargets — хост ленты (есть адрес) и хост замера на 443; адреса ленты нет — только хост замера, без строки
// ошибки; другой отказ — строка журнала.
func TestDirectTargets(t *testing.T) {
	l := &memLog{}
	got := DirectTargets(func() (string, int, error) { return "panel.example.net", 8443, nil }, "http://www.gstatic.com/generate_204", l)
	want := []DirectTarget{{RoleFeedHost, "panel.example.net", 8443}, {RoleProbeHost, "www.gstatic.com", DirectTCPPort}}
	if !slices.Equal(got, want) {
		t.Errorf("targets %+v", got)
	}
	missing := &service.CodeError{Code: service.CodeFeedSourceMissing, Message: "no"}
	got = DirectTargets(func() (string, int, error) { return "", 0, missing }, "http://www.gstatic.com/generate_204", l)
	if !slices.Equal(got, want[1:]) || l.text() != "" {
		t.Errorf("no device: %+v, log %q", got, l.text())
	}
	got = DirectTargets(func() (string, int, error) { return "", 0, errors.New("store: broken") }, "::", l)
	if len(got) != 0 || !strings.Contains(l.text(), "the feed host is not checked: store: broken") ||
		!strings.Contains(l.text(), "the probe host is not checked") {
		t.Errorf("broken: %+v, log %q", got, l.text())
	}
}

// TestStatusDirectNet — итог проверки — поле direct_net ответа status и события status; нет итога — поля нет.
func TestStatusDirectNet(t *testing.T) {
	s, _ := newTestServer(t)
	var cur *DirectNet
	var mu sync.Mutex
	s.SetDirectNet(func() *DirectNet {
		mu.Lock()
		defer mu.Unlock()
		return cur
	})
	b, err := json.Marshal(s.Status(Caller{}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "direct_net") {
		t.Errorf("status without a check: %s", b)
	}
	mu.Lock()
	cur = &DirectNet{Result: DirectTCPBlocked, AtMillis: 5, Blockers: []string{"NordVPN"}}
	mu.Unlock()
	a, p := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.ServeEvents(context.Background(), a, accept) }()
	c := &client{t: t, c: p}
	c.hello()
	read := func() map[string]any {
		t.Helper()
		if err := p.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		f, err := ReadFrame(p)
		if err != nil {
			t.Fatal(err)
		}
		var e struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(f, &e); err != nil {
			t.Fatal(err)
		}
		return e.Data
	}
	want := map[string]any{"result": "tcp_blocked", "at_ms": float64(5), "blockers": []any{"NordVPN"}}
	if got := read()["direct_net"]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("first event direct_net %v", got)
	}
	if err := s.PublishStatus(service.Status{State: service.StateDisconnected, KillSwitch: service.KillSwitchOff}); err != nil {
		t.Fatal(err)
	}
	if got := read()["direct_net"]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("published direct_net %v", got)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := wait(t, done); err != nil && !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "closed") {
		t.Logf("serve events: %v", err)
	}
}
