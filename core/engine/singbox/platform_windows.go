//go:build windows

package singbox

import (
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// Windows (служба tayra-service, docs/08-windows-architecture.md, «Туннель»): дескриптора TUN от системы нет — адаптер
// Wintun (DLL вшита в sing-tun, internal/wintun) создаёт sing-tun с auto_route и strict_route: false (Spec.SystemTun);
// kill switch — своя прослойка WFP службы (core/winsvc/firewall). Сеть по умолчанию и список интерфейсов sing-box берёт
// сам (монитор маршрутов sing-tun: NotifyRouteChange2, NotifyIpInterfaceChange), а сокеты всех движков привязывает к
// физическому интерфейсу Protector службы (IP_UNICAST_IF, core/winnet).

// checkPlatform — на Windows дескриптора нет (TunFD 0), TUN создаёт sing-box (Spec.SystemTun обязателен), сеть под
// туннелем не передаётся (sing-box находит её сам).
func checkPlatform(o StartOptions) error {
	if o.TunFD != 0 {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "tun descriptor %d on windows: the tun is created by sing-box", o.TunFD)
	}
	if o.Spec.SystemTun == nil {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "windows tunnel without a system tun (auto_route)")
	}
	if o.Network != (NetworkInterface{}) {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "network interface on windows: sing-box finds the default network itself")
	}
	return nil
}

// checkSetNetwork — смену сети на Windows sing-box видит сам (монитор маршрутов): служба её не сообщает.
func checkSetNetwork() error {
	return coreerr.New(coreerr.NotSupportedOnWindows, "set network on windows: sing-box follows the default route itself")
}

// Монитор сети по умолчанию и список интерфейсов — свои у sing-box (route/network.go: tun.NewDefaultInterfaceMonitor):
// на Windows платформа их не подменяет.
func (p *platform) UsePlatformDefaultInterfaceMonitor() bool { return false }

func (p *platform) UsePlatformNetworkInterfaces() bool { return false }

// OpenInterface — адаптер Wintun с параметрами входа TUN (адреса, MTU, auto_route, route_exclude_address): его создаёт и
// настраивает sing-tun (tun.New), маршруты ставит Start входа. Адаптер того же имени от прошлого запуска sing-tun
// открывает заново (tun_windows.go: CreateAdapter → OpenAdapter).
func (p *platform) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if options.FileDescriptor != 0 {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "tun descriptor on windows")
	}
	p.mu.Lock()
	p.tunAddrs = nil
	for _, a := range options.Inet4Address {
		p.tunAddrs = append(p.tunAddrs, a.Addr())
	}
	for _, a := range options.Inet6Address {
		p.tunAddrs = append(p.tunAddrs, a.Addr())
	}
	p.mu.Unlock()
	t, err := tun.New(*options)
	if err != nil {
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "create wintun adapter %s", options.Name)
	}
	if options.InterfaceMonitor != nil {
		options.InterfaceMonitor.RegisterMyInterface(options.Name)
	}
	return t, nil
}
