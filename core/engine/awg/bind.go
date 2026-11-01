package awg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
)

// protectedBind — UDP-сокеты amneziawg-go к ноде, каждый защищён VpnService.protect до bind. Стандартный StdNetBind
// движка свои сокеты защитить не даёт (список controlFns закрыт), поэтому здесь своя простая привязка: по пакету за
// вызов (BatchSize 1), без GSO и «липкого» адреса источника — для одного пира на телефоне этого достаточно.
// Защитить не удалось — сокет не открывается (ошибка Open), трафик не уходит в TUN по кругу.
type protectedBind struct {
	protector engine.Protector

	mu     sync.Mutex
	v4, v6 *net.UDPConn
}

func (b *protectedBind) control(_, _ string, c syscall.RawConn) error {
	var ok bool
	if err := c.Control(func(fd uintptr) { ok = b.protector.Protect(fd) }); err != nil {
		return coreerr.Wrap(coreerr.ProtectFailed, err, "awg socket: raw control")
	}
	if !ok {
		return coreerr.New(coreerr.ProtectFailed, "awg socket: VpnService.protect returned false")
	}
	return nil
}

func (b *protectedBind) listen(network string, port uint16) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: b.control}
	// Open движка контекста не даёт: сокет живёт до Close.
	pc, err := lc.ListenPacket(context.Background(), network, fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Open — сокет IPv4 обязателен; IPv6 — если в сети телефона он есть (нет — нода доступна только по IPv4, и об этом
// говорит ошибка Send к адресу IPv6).
func (b *protectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	v4, err := b.listen("udp4", port)
	if err != nil {
		return nil, 0, err
	}
	actual := uint16(v4.LocalAddr().(*net.UDPAddr).Port)
	b.v4 = v4
	fns := []conn.ReceiveFunc{receive(v4)}
	if v6, err := b.listen("udp6", actual); err == nil {
		b.v6 = v6
		fns = append(fns, receive(v6))
	}
	return fns, actual, nil
}

func receive(c *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = endpoint(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		return 1, nil
	}
}

func (b *protectedBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []error
	if b.v4 != nil {
		errs = append(errs, b.v4.Close())
		b.v4 = nil
	}
	if b.v6 != nil {
		errs = append(errs, b.v6.Close())
		b.v6 = nil
	}
	return errors.Join(errs...)
}

// SetMark — fwmark на Android не нужен: сокеты выводит из TUN protect.
func (b *protectedBind) SetMark(uint32) error { return nil }

func (b *protectedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	ap := netip.AddrPort(e)
	b.mu.Lock()
	c := b.v4
	if ap.Addr().Is6() {
		c = b.v6
	}
	b.mu.Unlock()
	if c == nil {
		return fmt.Errorf("awg send: no socket for the address family of the node (IPv6 is not available)")
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, ap); err != nil {
			return err
		}
	}
	return nil
}

func (b *protectedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return endpoint(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())), nil
}

func (b *protectedBind) BatchSize() int { return 1 }

// endpoint — адрес ноды для движка.
type endpoint netip.AddrPort

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e endpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary() //nolint:errcheck // MarshalBinary у netip.AddrPort ошибки не возвращает
	return b
}
func (e endpoint) DstIP() netip.Addr { return netip.AddrPort(e).Addr() }
func (e endpoint) SrcIP() netip.Addr { return netip.Addr{} }
