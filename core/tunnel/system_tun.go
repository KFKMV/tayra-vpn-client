package tunnel

import (
	"net/netip"

	"go4.org/netipx"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// TunInterfaceName — имя адаптера Wintun службы Windows (docs/08-windows-architecture.md, «Туннель»): его видно в
// «Сетевых подключениях», по нему kill switch разрешает трафик TUN (core/winsvc/firewall).
const TunInterfaceName = "Tayra"

// SystemTunSpec — TUN, который создаёт sing-box (Windows): маршруты всего IPv4 и IPv6 в TUN (auto_route), мимо TUN —
// tun_exclude ленты (route_exclude_address) без сетей, которые идут в TUN всегда (сеть TUN, peer.tunnel_net; на Android
// то же делает TunPlan: «сеть TUN и сети туннеля пользователя идут в TUN всегда»). routeAddress — сети в TUN вместо
// «всего» (только живой тест на раннере CI; в службе — nil). Чистая функция: проверяется и на Linux.
func SystemTunSpec(f nativev1.Feed, routeAddress []string) (*singbox.SystemTun, error) {
	s := f.Config.Settings
	if s == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "feed has no app settings (routing)")
	}
	always, err := alwaysTunneled(f)
	if err != nil {
		return nil, err
	}
	var b netipx.IPSetBuilder
	for _, c := range s.Routing.TunExclude {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "routing.tun_exclude")
		}
		b.AddPrefix(p.Masked())
	}
	for _, p := range always {
		b.RemovePrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "route exclude")
	}
	exclude := []string{}
	for _, p := range set.Prefixes() {
		exclude = append(exclude, p.String())
	}
	return &singbox.SystemTun{InterfaceName: TunInterfaceName, RouteExclude: exclude, RouteAddress: routeAddress}, nil
}
