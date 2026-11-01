package xray

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// Системный набор номера Xray — один на процесс (internet.UseAlternativeSystemDialer). Наш вариант защищает каждый
// сокет через VpnService.protect и, в отличие от RegisterDialerController (там ошибка контроллера только пишется в
// журнал), не открывает соединение, если защитить сокет не удалось: иначе оно ушло бы в TUN по кругу.
//
// Имена здесь не разрешаются: адреса нод разрешены до запуска (core/tunnel), имя в назначении — ошибка конфига.

var (
	dialerOnce sync.Once
	protector  atomic.Pointer[protectorRef]
)

type protectorRef struct{ p engine.Protector }

// installDialer — защищённый набор номера Xray с protector текущего туннеля.
func installDialer(p engine.Protector) {
	protector.Store(&protectorRef{p})
	dialerOnce.Do(func() { internet.UseAlternativeSystemDialer(protectedDialer{}) })
}

type protectedDialer struct{}

// control — VpnService.protect для сокета до connect/bind.
func control(_, _ string, c syscall.RawConn) error {
	ref := protector.Load()
	if ref == nil || ref.p == nil {
		return coreerr.New(coreerr.ProtectFailed, "xray socket: no protector installed")
	}
	var ok bool
	if err := c.Control(func(fd uintptr) { ok = ref.p.Protect(fd) }); err != nil {
		return coreerr.Wrap(coreerr.ProtectFailed, err, "xray socket: raw control")
	}
	if !ok {
		return coreerr.New(coreerr.ProtectFailed, "xray socket: VpnService.protect returned false")
	}
	return nil
}

func (protectedDialer) Dial(ctx context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	if dest.Address.Family().IsDomain() {
		return nil, fmt.Errorf("xray dial: destination is a domain name; node addresses must be resolved before start")
	}
	if dest.Network == xnet.Network_UDP {
		lc := net.ListenConfig{Control: control}
		local := "0.0.0.0:0"
		network := "udp4"
		if dest.Address.Family().IsIPv6() {
			local, network = "[::]:0", "udp6"
		}
		pc, err := lc.ListenPacket(ctx, network, local)
		if err != nil {
			return nil, err
		}
		// PacketConnWrapper — тот же тип, что у системного набора Xray: его ждёт транспорт Hysteria.
		return &internet.PacketConnWrapper{PacketConn: pc, Dest: &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)}}, nil
	}
	d := net.Dialer{Timeout: 16 * time.Second, Control: control,
		// Как у системного набора Xray (значения Chrome).
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second, Count: -1}}
	return d.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
}

func (protectedDialer) DestIpAddress() net.IP { return nil }
