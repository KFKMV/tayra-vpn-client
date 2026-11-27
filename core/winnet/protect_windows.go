//go:build windows

package winnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	mdns "github.com/miekg/dns"
	"golang.org/x/sys/windows"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

func unsafePointer(b *byte) unsafe.Pointer { return unsafe.Pointer(b) }

// Параметры сокетов Windows (ws2ipdef.h, winsock2.h): их нет в golang.org/x/sys/windows.
const (
	ipUnicastIF     = 31
	ipv6UnicastIF   = 31
	soProtocolInfoW = 0x2005
)

// Protector — аналог VpnService.protect: сокет движка привязывается к сети мимо TUN (Monitor.Default) параметром
// IP_UNICAST_IF (IPv4, номер интерфейса в сетевом порядке байт) и IPV6_UNICAST_IF (IPv6) — по семейству сокета
// (BindSocket). Маршруты auto_route ведут всё в TUN, а сокет с этой привязкой Windows отправляет через указанный
// интерфейс по его маршрутам. Сети нет или привязка не принялась — false: соединение не открывается (protect_failed),
// трафик движка в TUN по кругу не уходит. Каждую неудачу — в журнал (первую и каждую сотую); закрытый IPv6 сокета с двумя
// семействами (у сети мимо TUN нет IPv6) — тоже (первый раз и каждый сотый).
type Protector struct {
	m      *Monitor
	log    engine.Logger
	fails  atomic.Int64
	count  atomic.Int64
	closed atomic.Int64
	ifaceF func() (Interface, bool)
}

// NewProtector — Protector по монитору m.
func NewProtector(m *Monitor, log engine.Logger) *Protector {
	return &Protector{m: m, log: log, ifaceF: m.Default}
}

var _ engine.Protector = (*Protector)(nil)

// NewFixedProtector — Protector с неизменным интерфейсом i (живой тест на Windows: серверы лаборатории на 127.0.0.1 —
// привязка к loopback; в службе — NewProtector по монитору).
func NewFixedProtector(i Interface, log engine.Logger) *Protector {
	return &Protector{log: log, ifaceF: func() (Interface, bool) { return i, true }}
}

// Protect — fd — SOCKET из syscall.RawConn.Control.
func (p *Protector) Protect(fd uintptr) bool {
	i, ok := p.ifaceF()
	if !ok {
		p.fail(errors.New("no network outside the tunnel (no default route)"))
		return false
	}
	closed6, err := BindSocket(windows.Handle(fd), i.Index)
	if err != nil {
		p.fail(fmt.Errorf("bind to %s (index %d): %w", i.Name, i.Index, err))
		return false
	}
	if closed6 {
		if n := p.closed.Add(1); n == 1 || n%100 == 0 {
			p.log.Log(engine.LevelWarn, fmt.Sprintf("protect: %s (index %d) has no ipv6: ipv6 of a dual-stack socket is closed "+
				"(%d time(s)), its ipv4 goes outside the tunnel; ipv6 connections outside the tunnel fail instead of "+
				"looping back into the tun", i.Name, i.Index, n))
		}
	}
	p.count.Add(1)
	return true
}

// Count — сколько сокетов привязано (для журнала и тестов).
func (p *Protector) Count() int64 { return p.count.Load() }

func (p *Protector) fail(err error) {
	if n := p.fails.Add(1); n == 1 || n%100 == 0 {
		p.log.Log(engine.LevelWarn, fmt.Sprintf("protect: socket not bound outside the tunnel (%d time(s)), the connection "+
			"is not opened: %s", n, redact.Line(err.Error())))
	}
}

// Привязка по семейству — переменные ради теста (protect_windows_test.go: отказ IPV6_UNICAST_IF без сети без IPv6).
var (
	bind4 = func(s windows.Handle, index int) error {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(index))
		return windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIF, int(*(*uint32)(unsafe.Pointer(&b[0]))))
	}
	bind6 = func(s windows.Handle, index int) error {
		return windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIF, index)
	}
)

// BindSocket — привязка сокета s к интерфейсу index по его семейству (SO_PROTOCOL_INFOW):
//   - AF_INET — IP_UNICAST_IF, отказ — ошибка;
//   - AF_INET6 только IPv6 (IPV6_V6ONLY) — IPV6_UNICAST_IF, отказ — ошибка;
//   - AF_INET6 с двумя семействами (так Go создаёт сокет TCP и UDP к адресу IPv6 и UDP на «любом» адресе, например у
//     Xray-core) — IP_UNICAST_IF обязателен (отказ — ошибка) и IPV6_UNICAST_IF. Если у интерфейса нет IPv6
//     (WSAEADDRNOTAVAIL: IPv6 у адаптера выключен), IPv6 этого сокета закрывается: IPV6_UNICAST_IF — на loopback, где
//     маршрута к адресам интернета нет, и такое соединение отказывает сразу (closed6 — true, строка журнала у Protect).
//
// Почему не «достаточно одного из двух» (так было до 05.11.2026): сокет с двумя семействами принимал IP_UNICAST_IF и
// считался привязанным, а его IPv6 шёл по маршрутам системы — в TUN, снова в sing-box (final direct) и снова наружу по
// кругу, пока не кончались порты (полевой журнал 0.9.3: «Only one usage of each socket address», «bind: … lacked
// sufficient buffer space», 66 тысяч привязанных сокетов за 7 минут; docs/08, «Туннель»).
func BindSocket(s windows.Handle, index int) (closed6 bool, err error) {
	var info windows.WSAProtocolInfo
	n := int32(unsafe.Sizeof(info))
	if err := windows.Getsockopt(s, windows.SOL_SOCKET, soProtocolInfoW, (*byte)(unsafe.Pointer(&info)), &n); err != nil {
		return false, fmt.Errorf("socket family (SO_PROTOCOL_INFOW): %w", err)
	}
	switch info.AddressFamily {
	case windows.AF_INET:
		if err := bind4(s, index); err != nil {
			return false, fmt.Errorf("IP_UNICAST_IF: %w", err)
		}
		return false, nil
	case windows.AF_INET6:
	default:
		return false, fmt.Errorf("socket family %d is not ipv4 or ipv6", info.AddressFamily)
	}
	v6only, err := windows.GetsockoptInt(s, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
	if err != nil {
		return false, fmt.Errorf("IPV6_V6ONLY: %w", err)
	}
	err6 := bind6(s, index)
	if v6only != 0 {
		if err6 != nil {
			return false, fmt.Errorf("IPV6_UNICAST_IF: %w", err6)
		}
		return false, nil
	}
	if err := bind4(s, index); err != nil {
		return false, fmt.Errorf("IP_UNICAST_IF of a dual-stack socket: %w", err)
	}
	if err6 == nil {
		return false, nil
	}
	lo, err := loopbackIndex()
	if err != nil {
		return false, fmt.Errorf("IPV6_UNICAST_IF: %w; closing ipv6 of the dual-stack socket: %w", err6, err)
	}
	if err := bind6(s, lo); err != nil {
		return false, fmt.Errorf("IPV6_UNICAST_IF: %w; closing ipv6 of the dual-stack socket on loopback (index %d): %w", err6, lo, err)
	}
	return true, nil
}

// loopbackIndex — номер интерфейса loopback (Loopback Pseudo-Interface 1): к нему привязывается IPv6 сокета с двумя
// семействами, если у сети мимо TUN нет IPv6 (BindSocket).
var loopbackIndex = sync.OnceValues(func() (int, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0, fmt.Errorf("interfaces: %w", err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Index, nil
		}
	}
	return 0, errors.New("no loopback interface")
})

// ResolveTimeoutPerServer — сколько ждать ответа одного сервера DNS сети, прежде чем спросить следующий: общий срок
// задаёт вызывающий (tunnel.ResolveTimeout, 5 с), здесь — доля, чтобы недоступный первый сервер не съел весь срок.
const ResolveTimeoutPerServer = 2 * time.Second

// Resolve — адреса имени host через DNS сети мимо TUN (серверы интерфейса Monitor.Default), сокетом, привязанным
// Protector: имена нод не уходят в туннель (которого может ещё не быть) и не зависят от DNS системы (он ведёт в TUN).
// Сначала A, нет ни одной записи — AAAA. Серверы — по порядку интерфейса; ответ с ошибкой (NXDOMAIN) — окончательный.
func (p *Protector) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	i, ok := p.ifaceF()
	if !ok {
		return nil, errors.New("resolve: no network outside the tunnel")
	}
	servers, err := DNSServers(i.Index)
	if err != nil {
		return nil, fmt.Errorf("resolve: dns servers of %s: %w", i.Name, err)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("resolve: %s has no dns servers", i.Name)
	}
	var errs []error
	for _, qt := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		for _, s := range servers {
			addrs, err := p.exchange(ctx, s, host, qt)
			if err == nil && len(addrs) > 0 {
				return addrs, nil
			}
			var rc rcodeError
			if errors.As(err, &rc) && rc != mdns.RcodeServerFailure && rc != mdns.RcodeRefused {
				return nil, fmt.Errorf("resolve: %s", mdns.RcodeToString[int(rc)])
			}
			if err != nil {
				errs = append(errs, err)
			}
			if ctx.Err() != nil {
				return nil, errors.Join(append(errs, ctx.Err())...)
			}
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("resolve: no A or AAAA records")
	}
	return nil, errors.Join(errs...)
}

type rcodeError int

func (r rcodeError) Error() string { return "dns rcode " + mdns.RcodeToString[int(r)] }

func (p *Protector) exchange(ctx context.Context, server netip.Addr, host string, qt uint16) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, ResolveTimeoutPerServer)
	defer cancel()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var ok bool
		if err := c.Control(func(fd uintptr) { ok = p.Protect(fd) }); err != nil {
			return err
		}
		if !ok {
			return errors.New("dns socket is not bound outside the tunnel")
		}
		return nil
	}}
	conn, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(server, 53).String())
	if err != nil {
		return nil, err
	}
	defer conn.Close() //nolint:errcheck // ответ уже прочитан или запрос уже провален; ошибка закрытия ничего не меняет
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return nil, err
		}
	}
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(host), qt)
	m.RecursionDesired = true
	dc := &mdns.Conn{Conn: conn}
	if err := dc.WriteMsg(m); err != nil {
		return nil, err
	}
	r, err := dc.ReadMsg()
	if err != nil {
		return nil, err
	}
	if r.Id != m.Id {
		return nil, errors.New("dns answer id mismatch")
	}
	if r.Rcode != mdns.RcodeSuccess {
		return nil, rcodeError(r.Rcode)
	}
	var out []netip.Addr
	for _, rr := range r.Answer {
		switch a := rr.(type) {
		case *mdns.A:
			if ip, ok := netip.AddrFromSlice(a.A); ok {
				out = append(out, ip.Unmap())
			}
		case *mdns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
				out = append(out, ip)
			}
		}
	}
	return out, nil
}
