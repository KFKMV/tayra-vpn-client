//go:build linux && with_gvisor && with_quic && with_utls

package singbox

// Тест стека шлюза IPv6 (полевой журнал Windows 0.9.3+25, 08.11.2026): у сети мимо туннеля IPv6 нет, туннель IPv6 несёт;
// приложение набирает сайт мимо VPN по IPv6. Настоящий sing-box (стек gVisor TUN, правила маршрута этого пакета) с TUN
// в памяти, по другую сторону — стек gVisor «приложения»: SYN, ответ на него и данные видны так же, как у приложения
// за Wintun или VpnService. Ядро этой машины IPv6 может не иметь вовсе — тесту оно не нужно: IPv6 живёт только в двух
// стеках gVisor. Набор мимо VPN по IPv6 отказывает сразу (protect теста не принимает сокеты IPv6 — как Wi-Fi без IPv6),
// по IPv4 — доходит до сервера на lo пространства имён (unshare -rn).
//
// Без шлюза (DirectIPv6 true — прежний конфиг) — ошибка отчёта: TCP устанавливается (рукопожатие с приложением делает
// стек TUN до решения маршрута), затем сброс, на IPv4 приложение не переходит. Со шлюзом — отказ по SYN (RST вместо
// SYN-ACK), затем IPv4 работает, IPv6 через VPN — тоже.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Адреса теста: directIP — на lo пространства имён (сервер «direct»), vpnIP — нигде (через VPN отвечает выход теста),
// site6 — сайт по IPv6 (его нет нигде: мимо VPN не дойти, через VPN — отвечает выход теста).
const (
	gateDirectIP  = "198.18.0.20"
	gateVPNIP     = "198.18.0.99"
	gateDirect6   = "2001:db8:d::20"
	gateSite6     = "2001:db8:e::30"
	gateVPN6      = "2001:db8:a::30"
	gatePort      = 8080
	gateDirectNet = "2001:db8:d::/48"
	gateVPNNet6   = "2001:db8:a::/48"
)

func TestIPv6GateStack(t *testing.T) {
	if os.Getenv("TAYRA_NETNS") != "1" {
		gateReexecInNetns(t)
		return
	}
	for _, args := range [][]string{{"ip", "link", "set", "lo", "up"}, {"ip", "addr", "add", gateDirectIP + "/32", "dev", "lo"}} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	l, err := net.Listen("tcp", net.JoinHostPort(gateDirectIP, fmt.Sprint(gatePort)))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }),
		ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(l) //nolint:errcheck // Serve кончается закрытием в t.Cleanup
	t.Cleanup(func() { srv.Close() })

	ipRules := []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{"direct.lab"}},
		{Outbound: "direct", IPCIDR: []string{gateDirectNet, gateDirectIP + "/32"}}}
	netRules := []nativev1.RouteRule{{Outbound: "direct", IPCIDR: []string{gateDirectNet, gateDirectIP + "/32"}},
		{Outbound: "vpn", IPCIDR: []string{gateVPNNet6}}}

	// Ошибка отчёта: без шлюза IPv6 мимо VPN — рукопожатие с приложением, затем сброс.
	t.Run("without gate: handshake then reset", func(t *testing.T) {
		g := startGate(t, Spec{IPv6: true, DirectIPv6: true, Routing: gateRouting(ipRules, "vpn")})
		for _, c := range []struct{ addr, host string }{{gateDirect6, "x"}, {gateSite6, "direct.lab"}} {
			conn, d, err := g.dial(c.addr)
			if err != nil {
				t.Fatalf("[%s]: tcp is not established (%v): the old config did not reproduce the report: %v", c.addr, d, err)
			}
			body, err := gateGet(conn, c.host)
			if err == nil {
				t.Fatalf("[%s] %s: answer %q over ipv6 outside the vpn: the test network has no ipv6", c.addr, c.host, body)
			}
			t.Logf("[%s] host %s: tcp established in %v, then %v (as in the report: the app does not fall back to ipv4)", c.addr, c.host, d, err)
		}
	})

	// Случай 1 отчёта: сайты мимо VPN по имени и по сетям, final vpn, IPv6 у сети мимо туннеля нет.
	t.Run("sites outside the vpn: refused at setup, then ipv4", func(t *testing.T) {
		g := startGate(t, Spec{IPv6: true, Routing: gateRouting(ipRules, "vpn")})
		g.refused(gateDirect6)
		g.refused(gateSite6)
		g.get(gateDirectIP, "direct.lab", "direct")
		g.get(gateVPNIP, "other.lab", "vpn")
		g.udpRefused(gateSite6)
	})

	// Только сети мимо VPN: IPv6 к ним — отказ по SYN, остальное IPv6 — через VPN.
	t.Run("networks outside the vpn: ipv6 through the vpn works", func(t *testing.T) {
		g := startGate(t, Spec{IPv6: true, Routing: gateRouting(netRules, "vpn")})
		g.refused(gateDirect6)
		g.get(gateDirectIP, "x", "direct")
		g.get(gateVPN6, "x", "vpn")
		g.get(gateSite6, "x", "vpn")
		if got := g.vpn.seen(); !strings.Contains(got, "["+gateVPN6+"]") || !strings.Contains(got, "["+gateSite6+"]") {
			t.Fatalf("vpn outbound did not get the ipv6 destinations: %s", got)
		}
	})

	// Случай 2 отчёта: «VPN только для выбранных сайтов» — final direct.
	t.Run("vpn only for selected sites: refused at setup, then ipv4", func(t *testing.T) {
		g := startGate(t, Spec{IPv6: true, Routing: gateRouting([]nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{"vpn.lab"}}}, "direct")})
		g.refused(gateSite6)
		g.get(gateDirectIP, "other.lab", "direct")
		g.get(gateVPNIP, "vpn.lab", "vpn")
	})

	// Туннель без IPv6 (нода не выпускает): IPv6 — отказ по SYN (раньше правило стояло после sniff — сброс после рукопожатия).
	t.Run("tunnel without ipv6: refused at setup", func(t *testing.T) {
		g := startGate(t, Spec{Routing: gateRouting(nil, "vpn")})
		g.refused(gateVPN6)
		g.get(gateVPNIP, "x", "vpn")
	})
}

func gateRouting(rules []nativev1.RouteRule, final string) nativev1.Routing {
	return nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "all"}, TunExclude: []string{}, Rules: rules, Final: final}
}

// gate — работающий sing-box с TUN в памяти и стек «приложения».
type gate struct {
	t      *testing.T
	client *stack.Stack
	vpn    *gateVPN
	// unreach — сколько пакетов ICMPv6 «адресат недоступен» стек sing-box отправил приложению.
	unreach *atomic.Int64
}

func startGate(t *testing.T, s Spec) *gate {
	t.Helper()
	sbEP, clEP := channel.New(1024, 1500, ""), channel.New(1024, 1500, "")
	ctx, cancel := context.WithCancel(context.Background())
	var unreach atomic.Int64
	mt := &memTun{ep: sbEP, peer: clEP, ctx: ctx, unreach: &unreach}
	go pump(ctx, sbEP, clEP, &unreach)
	go pump(ctx, clEP, sbEP, nil)
	testTun = mt
	vpn := &gateVPN{}
	s.MTU, s.Inet4, s.Inet6 = 1500, netip.MustParsePrefix("172.19.0.1/30"), netip.MustParsePrefix("fdfe:dcba:9876::1/126")
	s.DNS = DNSServer{Type: "udp", Addr: netip.MustParseAddrPort("198.18.0.53:53")}
	s.CacheDir, s.LogLevel = t.TempDir(), "debug"
	s.Entries, s.Selected = []Entry{{Tag: "ep-0", Outbound: vpn}}, "ep-0"
	log := &gateLog{}
	b, err := Start(context.Background(), StartOptions{Spec: s, TunFD: 1, Network: NetworkInterface{Name: "lo", Index: 1, Type: "other"},
		Protector: gateProtector{}, Log: log})
	testTun = nil
	if err != nil {
		cancel()
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		cancel()
		if t.Failed() {
			for _, l := range log.all() {
				t.Log("journal: " + l)
			}
		}
	})
	t.Logf("ipv6 gate %s", IPv6Gate(s))
	return &gate{t: t, client: clientStack(t, clEP), vpn: vpn, unreach: &unreach}
}

func (g *gate) addr(ip string) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	a := netip.MustParseAddr(ip)
	p := ipv4.ProtocolNumber
	if a.Is6() {
		p = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.AsSlice()), Port: gatePort}, p
}

func (g *gate) dial(ip string) (net.Conn, time.Duration, error) {
	a, p := g.addr(ip)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := gonet.DialContextTCP(ctx, g.client, a, p)
	if err != nil {
		return nil, time.Since(start), err
	}
	g.t.Cleanup(func() { c.Close() })
	return c, time.Since(start), nil
}

// refused — TCP к ip отказан при установке (RST на SYN): сразу, без рукопожатия.
func (g *gate) refused(ip string) {
	g.t.Helper()
	c, d, err := g.dial(ip)
	if err == nil {
		body, gerr := gateGet(c, "x")
		g.t.Fatalf("[%s]: tcp established (%v), then %q %v: not refused at setup", ip, d, body, gerr)
	}
	if !strings.Contains(err.Error(), "refused") || d > time.Second {
		g.t.Fatalf("[%s]: %v in %v, want connection refused at once", ip, err, d)
	}
	g.t.Logf("[%s]: refused at setup in %v (%v)", ip, d, err)
}

// get — HTTP к ip с заголовком Host host отвечает want.
func (g *gate) get(ip, host, want string) {
	g.t.Helper()
	c, d, err := g.dial(ip)
	if err != nil {
		g.t.Fatalf("%s %s: %v (%v)", ip, host, err, d)
	}
	body, err := gateGet(c, host)
	if err != nil || body != want {
		g.t.Fatalf("%s %s: %q %v, want %q", ip, host, body, err, want)
	}
	g.t.Logf("%s host %s: %q", ip, host, body)
}

// udpRefused — UDP к ip (как QUIC) получает ICMPv6 «адресат недоступен» сразу, а не ждёт ответа: пакет виден в TUN
// (gonet ошибку ICMP чтением не отдаёт, поэтому проверка — по пакетам к приложению).
func (g *gate) udpRefused(ip string) {
	g.t.Helper()
	a, p := g.addr(ip)
	c, err := gonet.DialUDP(g.client, nil, &a, p)
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck // сокет теста
	before := g.unreach.Load()
	start := time.Now()
	if _, err := c.Write([]byte("quic initial (test)")); err != nil {
		g.t.Fatal(err)
	}
	for g.unreach.Load() == before {
		if time.Since(start) > time.Second {
			g.t.Fatalf("udp [%s]: no icmpv6 destination unreachable to the app in 1 s", ip)
		}
		time.Sleep(5 * time.Millisecond)
	}
	g.t.Logf("udp [%s]: icmpv6 destination unreachable to the app in %v", ip, time.Since(start))
}

func gateGet(c net.Conn, host string) (string, error) {
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(c, "GET /where HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck // тело читается ниже
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// clientStack — стек «приложения»: адреса TUN (как у системы за Wintun или VpnService), всё — в TUN.
func clientStack(t *testing.T, ep *channel.Endpoint) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol,
			ipv6.NewProtocolWithOptions(ipv6.Options{DADConfigs: stack.DADConfigurations{DupAddrDetectTransmits: 0}})},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("client nic: %v", err)
	}
	for _, a := range []struct {
		p    tcpip.NetworkProtocolNumber
		addr string
	}{{ipv4.ProtocolNumber, "172.19.0.1"}, {ipv6.ProtocolNumber, "fdfe:dcba:9876::1"}} {
		ip := netip.MustParseAddr(a.addr)
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: a.p,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
			t.Fatalf("client address %s: %v", a.addr, err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	t.Cleanup(s.Close)
	return s
}

// pump — пакеты из from во to (копией: у стеков свои буферы); unreach — счёт ICMPv6 «адресат недоступен» (nil — нет).
func pump(ctx context.Context, from, to *channel.Endpoint, unreach *atomic.Int64) {
	for {
		pkt := from.ReadContext(ctx)
		if pkt == nil {
			return
		}
		b := pkt.ToView().AsSlice()
		countUnreachable(b, unreach)
		inject(to, b)
		pkt.DecRef()
	}
}

// countUnreachable — пакет b к приложению — ICMPv6 «адресат недоступен»: счёт n (nil — не считать).
func countUnreachable(b []byte, n *atomic.Int64) {
	if n == nil || len(b) <= header.IPv6MinimumSize || header.IPVersion(b) != header.IPv6Version {
		return
	}
	h := header.IPv6(b)
	if h.TransportProtocol() == header.ICMPv6ProtocolNumber && header.ICMPv6(h.Payload()).Type() == header.ICMPv6DstUnreachable {
		n.Add(1)
	}
}

func inject(to *channel.Endpoint, b []byte) {
	if len(b) == 0 {
		return
	}
	p := ipv4.ProtocolNumber
	if header.IPVersion(b) == header.IPv6Version {
		p = ipv6.ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
	to.InjectInbound(p, pkt)
	pkt.DecRef()
}

// memTun — TUN в памяти (tun.GVisorTun): стек sing-box получает channel.Endpoint, пакеты в обе стороны переносит pump.
type memTun struct {
	ep, peer *channel.Endpoint
	ctx      context.Context
	unreach  *atomic.Int64
}

var _ tun.GVisorTun = (*memTun)(nil)

func (m *memTun) Read([]byte) (int, error) {
	<-m.ctx.Done()
	return 0, io.EOF
}
func (m *memTun) Write(b []byte) (int, error)          { inject(m.peer, b); return len(b), nil }
func (m *memTun) Name() (string, error)                { return "tayra-test", nil }
func (m *memTun) Start() error                         { return nil }
func (m *memTun) Close() error                         { return nil }
func (m *memTun) UpdateRouteOptions(tun.Options) error { return nil }
func (m *memTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	// Сюда пишет и ответы отказа (RST, ICMP) диспетчер потоков sing-tun — мимо channel.Endpoint.
	b := pkt.ToView().AsSlice()
	countUnreachable(b, m.unreach)
	inject(m.peer, b)
	return len(b), nil
}
func (m *memTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return m.ep, stack.NICOptions{}, nil
}

// gateVPN — выход «через VPN» в процессе (engine.Dialer, мост tayra-bridge): любой адрес отвечает "vpn", адреса
// назначения записываются.
type gateVPN struct {
	mu    sync.Mutex
	dests []string
}

func (v *gateVPN) seen() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return strings.Join(v.dests, " ")
}

func (v *gateVPN) Close() error { return nil }

func (v *gateVPN) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	v.mu.Lock()
	v.dests = append(v.dests, address)
	v.mu.Unlock()
	a, b := net.Pipe()
	go func() {
		defer b.Close() //nolint:errcheck // конец ответа
		if _, err := http.ReadRequest(bufio.NewReader(b)); err != nil {
			return
		}
		fmt.Fprint(b, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nvpn")
	}()
	return a, nil
}

func (v *gateVPN) ListenPacket(context.Context) (net.PacketConn, error) {
	return nil, errors.New("udp through the test vpn is not needed")
}

var _ engine.Dialer = (*gateVPN)(nil)

// gateProtector — сеть мимо туннеля без IPv6: сокет IPv6 не защищается (набор direct по IPv6 отказывает сразу, как
// на Wi-Fi без IPv6), IPv4 — защищается.
type gateProtector struct{}

func (gateProtector) Protect(fd uintptr) bool {
	d, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
	return err == nil && d != unix.AF_INET6
}

type gateLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *gateLog) Log(level, message string) {
	l.mu.Lock()
	l.lines = append(l.lines, level+" "+message)
	l.mu.Unlock()
}

func (l *gateLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// gateReexecInNetns — тот же тест в новом сетевом пространстве имён (unshare -rn, иначе sudo -n unshare -n): адрес
// сервера «direct» — на его lo. Ни то, ни другое недоступно — пропуск с причиной (в CI с TAYRA_LIVE_REQUIRED — отказ).
func gateReexecInNetns(t *testing.T) {
	if testing.Short() {
		t.Skip("stack test is skipped in -short mode")
	}
	var prefix []string
	for _, p := range [][]string{{"unshare", "-rn"}, {"sudo", "-n", "unshare", "-n"}} {
		if err := exec.Command(p[0], append(p[1:], "true")...).Run(); err == nil {
			prefix = p
			break
		}
	}
	if prefix == nil {
		const why = "stack test needs a network namespace: neither 'unshare -rn' nor 'sudo -n unshare -n' works here"
		if os.Getenv("TAYRA_LIVE_REQUIRED") == "1" {
			t.Fatal(why)
		}
		t.Skip(why)
	}
	args := append(prefix[1:], "env", "TAYRA_NETNS=1", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=3m")
	out, err := exec.Command(prefix[0], args...).CombinedOutput()
	t.Logf("netns run (%s):\n%s", strings.Join(prefix, " "), out)
	if err != nil {
		t.Fatalf("stack test in netns failed: %v", err)
	}
}
