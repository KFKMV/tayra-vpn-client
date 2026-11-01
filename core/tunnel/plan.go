// Package tunnel — туннель приложения целиком (docs/02-engines.md, «Устройство туннеля»): из ленты native-v1 и
// параметров службы — план TUN для VpnService.Builder (Plan), входы всех движков (адаптеры core/engine/*) и один
// sing-box, который владеет TUN (Start); смена входа без закрытия TUN (Select), замер варианта реальным
// HTTP-запросом через вход (Probe), состояние без адресов и ключей (Status).
package tunnel

import (
	"net/netip"
	"slices"

	"go4.org/netipx"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Адреса TUN приложения. IPv4 — 172.19.0.0/30: сервер резервирует этот диапазон за TUN приложения и не даёт занять
// его сетью туннеля (VPN-system docs/04). IPv6 — частный адрес fdfe:dcba:9876::1/126 (тот же, что берёт sing-box
// по умолчанию): у TUN должен быть адрес IPv6, чтобы маршрут ::/0 вёл в него всегда, даже когда IPv6 туннель не несёт
// (тогда sing-box его отклоняет, requirements.ipv6 = block_unless_tunneled).
var (
	TunInet4 = netip.MustParsePrefix("172.19.0.1/30")
	TunInet6 = netip.MustParsePrefix("fdfe:dcba:9876::1/126")
	// TunDNS — адрес DNS, который служба отдаёт системе (Builder.addDnsServer); запросы к нему (и любые на порт 53)
	// sing-box перехватывает и разрешает через туннель.
	TunDNS = netip.MustParseAddr("172.19.0.2")
)

// TunMTU — MTU TUN: 9000, как у sing-box на Android (65535 на части устройств даёт ENOBUFS). Пакеты внутри
// туннеля режут сами движки (у AmneziaWG — peer.mtu ленты).
const TunMTU = 9000

// TunPlan — что служба Android передаёт VpnService.Builder до establish(). Это план Android (маршруты 13+ и 10–12,
// приложения через Builder), но код чистый — без вызовов системы, поэтому собирается и под Windows: tunnel.Start
// проверяет им ленту на любой ОС. Служба Windows план Builder не строит: TUN и маршруты там создаёт sing-box
// (auto_route; tun_exclude — его route_exclude_address), это этап W1 (docs/08-windows-architecture.md, «Туннель»).
type TunPlan struct {
	Address4 string `json:"address4"`
	Address6 string `json:"address6"`
	DNS      string `json:"dns"`
	MTU      int    `json:"mtu"`
	// Routes — маршруты в TUN для Android 13+ (addRoute): 0.0.0.0/0, ::/0, сеть TUN и сети туннеля пользователя.
	Routes []string `json:"routes"`
	// Exclude — tun_exclude ленты для Android 13+ (excludeRoute).
	Exclude []string `json:"exclude"`
	// LegacyRoutes — Android 10–12 (excludeRoute нет): 0.0.0.0/0 и ::/0 минус tun_exclude, сеть за сетью, плюс сеть
	// TUN и сети туннеля пользователя.
	LegacyRoutes []string `json:"legacy_routes"`
	// AppsMode — режим ленты (routing.apps.mode): all, bypass или only.
	AppsMode string `json:"apps_mode"`
	// AppsSystem — что делает с Apps система (VpnService.Builder): none — ничего, disallowed —
	// addDisallowedApplication для каждого (приложение вне VPN, «скрыть VPN»), allowed — addAllowedApplication (в TUN
	// только они; панель без routing.apps.hidden при only). При allowed в Apps — и «Без интернета» (Blocked): они
	// должны войти в TUN, чтобы ядро их отклонило. Свой пакет служба держит в VPN сама (appsFor).
	AppsSystem string   `json:"apps_system"`
	Apps       []string `json:"apps"`
	// ThroughTayra — приложения мимо VPN «напрямую через Tayra» при bypass: в TUN, ядро выпускает их напрямую
	// (singbox.DirectApps). ThroughTayraOthers — при only «напрямую через Tayra» все приложения, кроме VPNApps, «Без
	// интернета» и Apps (скрытых). Только для журнала службы (счёт, без имён): правила строит ядро (Start).
	ThroughTayra       []string `json:"through_tayra"`
	ThroughTayraOthers bool     `json:"through_tayra_others"`
	// VPNApps — при only: приложения через VPN (routing.apps.list); служба проверяет, что хоть одно установлено
	// (apps_none_installed). Иначе пусто.
	VPNApps []string `json:"vpn_apps"`
	// Blocked — «Без интернета» (routing.apps.blocked): в TUN всегда, соединения отклоняет sing-box по владельцу
	// соединения (singbox.Config, правило package_name → reject).
	Blocked []string `json:"blocked"`
	// KillSwitch — kill switch для приложений через VPN (routing.apps.kill_switch).
	KillSwitch bool `json:"kill_switch"`
	// Blocking — «блокирующий» VPN на время, пока VPN не подключён (выключен, подключается, упал): TUN без выхода только
	// для этих приложений, остальной трафик напрямую; nil — блокировать нечего (BlockingFor).
	Blocking *BlockingPlan `json:"blocking"`
}

// BlockingPlan — приложения блокирующего VPN: Mode allowed — только Apps (Builder.addAllowedApplication), disallowed —
// все, кроме Apps (addDisallowedApplication; свой пакет служба добавляет сама: запросы приложения к API и ленте идут
// мимо блокировки). Свой пакет в allowed служба убирает: себя приложение не блокирует.
type BlockingPlan struct {
	Mode string   `json:"mode"`
	Apps []string `json:"apps"`
}

// Что система делает с TunPlan.Apps (AppsSystem).
const (
	AppsSystemNone       = "none"
	AppsSystemDisallowed = "disallowed"
	AppsSystemAllowed    = "allowed"
)

// appsRoute — как идут приложения по routing.apps (VPN-system docs/04, «Приложения мимо VPN: напрямую через Tayra или
// скрыть VPN»): что исключает система (VpnService.Builder) и кто идёт «напрямую через Tayra» (ядро, без своего пакета —
// его добавляет Start).
//   - all — система исключает скрытых (hidden: «Скрыть VPN от приложений» при «все через VPN», панель с 28.10.2026),
//     остальные — в VPN, «напрямую» нет; скрытых нет — система ничего не делает;
//   - bypass — система исключает скрытых (hidden), остальные из List — «напрямую через Tayra»;
//   - only — система исключает скрытых (hidden не из List), «напрямую через Tayra» — все остальные, кроме List и
//     «Без интернета»;
//   - панель без hidden (старше 28.10.2026) — как раньше: bypass — система исключает весь List, only — в TUN только List
//     (и «Без интернета»), «напрямую» нет (замечание apps_hidden_missing уже в ленте).
//
// «Без интернета» всегда в TUN: из системного исключения и из «напрямую» они убраны (панель такого не сохраняет;
// блокировка сильнее).
func appsRoute(a nativev1.Apps) (system string, apps []string, direct singbox.DirectApps) {
	blocked := a.BlockedApps()
	list := a.List
	if list == nil {
		list = []string{}
	}
	switch {
	case a.Mode == "bypass" && a.ThroughTayra():
		hidden := minus(intersect(a.Hidden, list), blocked)
		return AppsSystemDisallowed, hidden, singbox.DirectApps{Packages: minus(minus(list, hidden), blocked)}
	case a.Mode == "bypass":
		return AppsSystemDisallowed, minus(list, blocked), singbox.DirectApps{}
	case a.Mode == "only" && a.ThroughTayra():
		return AppsSystemDisallowed, minus(minus(a.Hidden, list), blocked), singbox.DirectApps{Others: true, Except: union(list, blocked)}
	case a.Mode == "only":
		return AppsSystemAllowed, union(list, blocked), singbox.DirectApps{}
	case a.Mode == "all":
		if hidden := minus(a.Hidden, blocked); len(hidden) > 0 {
			return AppsSystemDisallowed, hidden, singbox.DirectApps{}
		}
	}
	return AppsSystemNone, []string{}, singbox.DirectApps{}
}

// intersect — записи a, которые есть в b, в порядке a.
func intersect(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// Режимы блокирующего VPN (BlockingPlan.Mode).
const (
	BlockAllowed    = "allowed"
	BlockDisallowed = "disallowed"
)

// BlockingFor — что блокировать, пока VPN не подключён (VPN-system docs/04, «Приложения без интернета и kill switch»):
//   - kill switch: приложения, идущие через VPN, — при only выбранные (и «Без интернета»), при bypass — все, кроме
//     выбранных «мимо VPN», при all — все, кроме скрытых (hidden). Приложения мимо VPN — и «напрямую через Tayra», и
//     «скрыть VPN» — kill switch не трогает: при bypass и all они в списке исключений, при only — не в списке
//     блокируемых (решение 28.10.2026);
//   - без kill switch — только «Без интернета»; пусто — nil (блокирующий VPN не нужен).
func BlockingFor(a nativev1.Apps) *BlockingPlan {
	blocked := a.BlockedApps()
	if a.KillSwitchOn() {
		switch a.Mode {
		case "only":
			return &BlockingPlan{Mode: BlockAllowed, Apps: union(a.List, blocked)}
		case "bypass":
			return &BlockingPlan{Mode: BlockDisallowed, Apps: minus(a.List, blocked)}
		default:
			// «Все через VPN»: блокируются все, кроме скрытых — они мимо VPN (kill switch приложения мимо VPN не трогает).
			return &BlockingPlan{Mode: BlockDisallowed, Apps: minus(a.Hidden, blocked)}
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	return &BlockingPlan{Mode: BlockAllowed, Apps: slices.Clone(blocked)}
}

// union — a и затем b без повторов, в порядке появления.
func union(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	for _, x := range append(slices.Clone(a), b...) {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// minus — a без записей b.
func minus(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// alwaysTunneled — сети, которые идут в TUN всегда: сеть самого TUN (адрес DNS 172.19.0.2 лежит внутри
// 172.16.0.0/12 — её обычно исключает «локальная сеть мимо VPN») и сети туннеля пользователя (peer.tunnel_net).
func alwaysTunneled(f nativev1.Feed) ([]netip.Prefix, error) {
	out := []netip.Prefix{TunInet4.Masked(), TunInet6.Masked()}
	nets, err := tunnelNets(f)
	return append(out, nets...), err
}

// tunnelNets — peer.tunnel_net всех пиров WireGuard/AmneziaWG ленты.
func tunnelNets(f nativev1.Feed) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, n := range f.Config.Nodes {
		for _, e := range n.Endpoints {
			if e.Peer == nil || e.Peer.TunnelNet == "" {
				continue
			}
			p, err := netip.ParsePrefix(e.Peer.TunnelNet)
			if err != nil {
				return nil, coreerr.Wrap(coreerr.EndpointInvalid, err, "peer tunnel_net of %s/%s", n.Name, e.Endpoint.ID)
			}
			if !slices.Contains(out, p.Masked()) {
				out = append(out, p.Masked())
			}
		}
	}
	return out, nil
}

// Plan — план TUN по ленте: маршрутизация settings.routing как есть (план #91, 2.3). Ленты без settings (устройство
// не нашего приложения) — ошибка: своих значений маршрутизации у приложения нет.
func Plan(f nativev1.Feed) (TunPlan, error) {
	s := f.Config.Settings
	if s == nil {
		return TunPlan{}, coreerr.New(coreerr.TunnelOptionsInvalid, "feed has no app settings (routing)")
	}
	r := s.Routing
	switch r.Apps.Mode {
	case "all", "bypass", "only":
	default:
		return TunPlan{}, coreerr.New(coreerr.TunnelOptionsInvalid, "routing.apps.mode %q", r.Apps.Mode)
	}
	if r.Apps.Mode == "only" && len(r.Apps.List) == 0 {
		// «Только эти приложения» с пустым списком: Builder без addAllowedApplication пустил бы в VPN все.
		return TunPlan{}, coreerr.New(coreerr.TunnelOptionsInvalid, "routing.apps.mode only with an empty list")
	}
	var exclude []netip.Prefix
	for _, s := range r.TunExclude {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return TunPlan{}, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "routing.tun_exclude")
		}
		exclude = append(exclude, p.Masked())
	}
	always, err := alwaysTunneled(f)
	if err != nil {
		return TunPlan{}, err
	}
	routes := []string{"0.0.0.0/0", "::/0"}
	for _, p := range always {
		routes = append(routes, p.String())
	}
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	b.AddPrefix(netip.MustParsePrefix("::/0"))
	for _, p := range exclude {
		b.RemovePrefix(p)
	}
	for _, p := range always {
		b.AddPrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		return TunPlan{}, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "legacy routes")
	}
	var legacy []string
	for _, p := range set.Prefixes() {
		legacy = append(legacy, p.String())
	}
	blocked := r.Apps.BlockedApps()
	system, apps, direct := appsRoute(r.Apps)
	through := direct.Packages
	if through == nil {
		through = []string{}
	}
	vpnApps := []string{}
	if r.Apps.Mode == "only" {
		vpnApps = slices.Clone(r.Apps.List)
	}
	ex := make([]string, len(exclude))
	for i, p := range exclude {
		ex[i] = p.String()
	}
	return TunPlan{Address4: TunInet4.String(), Address6: TunInet6.String(), DNS: TunDNS.String(), MTU: TunMTU,
		Routes: routes, Exclude: ex, LegacyRoutes: legacy, AppsMode: r.Apps.Mode, AppsSystem: system, Apps: apps,
		ThroughTayra: through, ThroughTayraOthers: direct.Others, VPNApps: vpnApps, Blocked: slices.Clone(blocked),
		KillSwitch: r.Apps.KillSwitchOn(), Blocking: BlockingFor(r.Apps)}, nil
}
