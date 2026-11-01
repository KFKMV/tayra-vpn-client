//go:build windows

package tunnel

import (
	"fmt"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// windowsRouteAddress — сети в TUN вместо «всего IPv4 и IPv6». nil — обычная работа службы; живой тест на раннере CI
// (live_windows_test.go) ставит тестовые сети, чтобы туннель не забрал сеть всей машины.
var windowsRouteAddress []string

// windowsDNSMode — dns_mode TUN: "" — обычная работа (DNS адаптера — 172.19.0.2, перехват sing-box); живой тест на
// раннере CI ставит "disabled", чтобы DNS раннера не ушёл в туннель лаборатории.
var windowsDNSMode string

// platformSpec — Windows: TUN создаёт sing-box (SystemTunSpec). Правила приложений ленты (routing.apps: имена пакетов
// Android, «Без интернета», «напрямую через Tayra») к программам Windows не относятся: туннель идёт для всего
// компьютера, а это явно пишется в журнал (docs/07-configuration.md, «Служба Windows»), а не теряется молча.
func platformSpec(s *singbox.Spec, f nativev1.Feed, p Platform) error {
	t, err := SystemTunSpec(f, windowsRouteAddress)
	if err != nil {
		return err
	}
	t.DNSMode = windowsDNSMode
	s.SystemTun = t
	a := f.Config.Settings.Routing.Apps
	if a.Mode != "all" || len(a.BlockedApps()) > 0 || len(a.Hidden) > 0 {
		p.Log(engine.LevelInfo, fmt.Sprintf("tunnel: routing.apps (mode %s, %d app(s), %d blocked, %d hidden) are android app "+
			"rules: on windows the whole computer goes by the other rules of the feed", a.Mode, len(a.List), len(a.BlockedApps()), len(a.Hidden)))
	}
	s.Blocked, s.Direct = nil, singbox.DirectApps{}
	return nil
}

// ownPackageRequired — на Windows своего пакета нет (правила приложений не применяются).
const ownPackageRequired = false
