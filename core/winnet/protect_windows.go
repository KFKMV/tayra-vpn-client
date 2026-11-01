//go:build windows

package winnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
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

// Параметры сокетов Windows (ws2ipdef.h): их нет в golang.org/x/sys/windows.
const (
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

// Protector — аналог VpnService.protect: сокет движка привязывается к сети мимо TUN (Monitor.Default) параметром
// IP_UNICAST_IF (IPv4, номер интерфейса в сетевом порядке байт) и IPV6_UNICAST_IF (IPv6). Маршруты auto_route ведут
// всё в TUN, а сокет с этой привязкой Windows отправляет через указанный интерфейс по его маршрутам. Сети нет или
// привязка не принялась ни для одного семейства — false: соединение не открывается (protect_failed), трафик движка в
// TUN по кругу не уходит. Каждую неудачу — в журнал (первую и каждую сотую).
type Protector struct {
	m      *Monitor
	log    engine.Logger
	fails  atomic.Int64
	count  atomic.Int64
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
	if err := BindSocket(windows.Handle(fd), i.Index); err != nil {
		p.fail(fmt.Errorf("bind to %s (index %d): %w", i.Name, i.Index, err))
		return false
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

// BindSocket — IP_UNICAST_IF и IPV6_UNICAST_IF на интерфейс index. Семейство сокета здесь не известно (Protect получает
// только дескриптор): ставятся оба, и достаточно одного — IP_UNICAST_IF отказывает на сокете только IPv6
// (IPV6_V6ONLY), IPV6_UNICAST_IF — на сокете AF_INET и при выключенном IPv6 интерфейса (так же control.BindToInterface
// sing-box без адреса).
func BindSocket(s windows.Handle, index int) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(index))
	err4 := windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIF, int(*(*uint32)(unsafe.Pointer(&b[0]))))
	err6 := windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIF, index)
	if err4 != nil && err6 != nil {
		return fmt.Errorf("IP_UNICAST_IF: %w; IPV6_UNICAST_IF: %w", err4, err6)
	}
	return nil
}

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
