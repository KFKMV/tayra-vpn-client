package tunnel

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// TestIPv6GateConfig — шлюз IPv6 (полевой журнал Windows 0.9.3+25, 08.11.2026: Wi-Fi без IPv6, «Подключать выбранные
// сайты без VPN» — speedtest.net «Соединение было неожиданно прервано», с «VPN только для выбранных сайтов» — нет
// интернета). Правила шлюза стоят до sniff — значит, решаются по SYN, до рукопожатия с приложением (проверено стеком:
// singbox.TestIPv6GateStack; живые — TestLiveProfilesDirectSites, у Windows — TestLiveWindowsSystem). Для каждой
// ленты — режим, правила шлюза в порядке и разбор настоящим sing-box (Validate).
func TestIPv6GateConfig(t *testing.T) {
	const (
		dns6    = `{"action":"hijack-dns","ip_version":6,"port":53}`
		dot6    = `{"action":"reject","ip_cidr":["fdfe:dcba:9876::/126"],"ip_version":6,"port":853},{"ip_version":6,"outbound":"vpn","port":853}`
		reject6 = `{"action":"reject","ip_version":6}`
	)
	lan := []string{"192.168.0.0/16", "fc00::/7", "fe80::/10"}
	for _, c := range []struct {
		name         string
		ipv6, direct bool
		routing      nativev1.Routing
		nets         []netip.Prefix
		mode, gate   string
	}{
		{name: "tunnel without ipv6", routing: nativev1.Routing{Final: "vpn"},
			mode: singbox.GateAll, gate: dns6 + "," + reject6},
		{name: "ipv6 outside the tunnel", ipv6: true, direct: true,
			routing: nativev1.Routing{Rules: []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{"speedtest.net"}}}, Final: "vpn"},
			mode:    singbox.GateOff, gate: ""},
		// Случай 1 отчёта: сайты мимо VPN по имени, final vpn, «Доступ к локальной сети» включён (частные сети — tun_exclude).
		{name: "sites outside the vpn by name", ipv6: true, routing: nativev1.Routing{TunExclude: lan,
			Rules: []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{"2ip.io", "speedtest.net"}}}, Final: "vpn"},
			mode: singbox.GateExceptVPNNetworks,
			gate: dns6 + "," + dot6 + `,{"action":"reject","ip_cidr":["fc00::/7","fe80::/10"]},` + reject6},
		// Случай 2: «VPN только для выбранных сайтов» — final direct.
		{name: "vpn only for selected sites", ipv6: true,
			routing: nativev1.Routing{Rules: []nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{"example.com"}},
				{Outbound: "vpn", IPCIDR: []string{"10.0.0.0/8", "fc00::/7"}}}, Final: "direct"},
			mode: singbox.GateExceptVPNNetworks,
			gate: dns6 + "," + dot6 + `,{"ip_cidr":["fc00::/7"],"outbound":"vpn"},` + reject6},
		// Только сети: мимо VPN по IPv6 — отказ по SYN, остальное IPv6 — через VPN (как раньше).
		{name: "networks only", ipv6: true, nets: []netip.Prefix{netip.MustParsePrefix("fd00:1::/64")},
			routing: nativev1.Routing{Rules: []nativev1.RouteRule{{Outbound: "direct", IPCIDR: []string{"2001:db8:d::/48", "198.18.0.0/24"}},
				{Outbound: "vpn", IPCIDR: []string{"2001:db8:a::/48"}}}, Final: "vpn"},
			mode: singbox.GateDirectNetworks,
			gate: dns6 + "," + dot6 + `,{"ip_cidr":["fd00:1::/64"],"outbound":"vpn"},{"action":"reject","ip_cidr":["2001:db8:d::/48"]},` +
				`{"ip_cidr":["2001:db8:a::/48"],"outbound":"vpn"}`},
		// Порядок правил ленты: сеть vpn до сайта мимо VPN — через VPN; после него — отказ (соединение могло быть к сайту).
		{name: "order of rules", ipv6: true,
			routing: nativev1.Routing{Rules: []nativev1.RouteRule{{Outbound: "vpn", IPCIDR: []string{"2001:db8:a::/48"}},
				{Outbound: "direct", DomainSuffix: []string{"example.org"}, IPCIDR: []string{"2001:db8:b::/48"}},
				{Outbound: "vpn", IPCIDR: []string{"2001:db8:c::/48"}}}, Final: "vpn"},
			mode: singbox.GateExceptVPNNetworks,
			gate: dns6 + "," + dot6 + `,{"ip_cidr":["2001:db8:a::/48"],"outbound":"vpn"},{"action":"reject","ip_cidr":["2001:db8:b::/48"]},` +
				`{"action":"reject","ip_cidr":["2001:db8:c::/48"]},` + reject6},
	} {
		r := c.routing
		r.Mode, r.Apps = "all", nativev1.Apps{Mode: "all"}
		if r.TunExclude == nil {
			r.TunExclude = []string{}
		}
		spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, IPv6: c.ipv6, DirectIPv6: c.direct, Routing: r,
			TunnelNets: c.nets, DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn",
			Entries: []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}}, Selected: "ep-0"}
		if got := singbox.IPv6Gate(spec); got != c.mode {
			t.Errorf("%s: mode %q, want %q", c.name, got, c.mode)
		}
		cfg, err := singbox.Config(spec)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := singbox.Validate(spec); err != nil {
			t.Fatalf("%s: sing-box does not accept the config: %v", c.name, err)
		}
		b, _ := json.Marshal(cfg["route"].(map[string]any)["rules"]) //nolint:errcheck // список карт из строк
		rules := string(b)
		before, _, ok := strings.Cut(rules, `{"action":"sniff"}`)
		if !ok {
			t.Fatalf("%s: no sniff rule: %s", c.name, rules)
		}
		if got := strings.TrimSuffix(strings.TrimPrefix(before, "["), ","); got != c.gate {
			t.Errorf("%s: rules before sniff\n  %s\nwant\n  %s", c.name, got, c.gate)
		}
		// После sniff правил ip_version 6 нет: шлюз — только до рукопожатия.
		_, after, _ := strings.Cut(rules, `{"action":"sniff"}`)
		if strings.Contains(after, `"ip_version":6`) {
			t.Errorf("%s: ipv6 rule after sniff: %s", c.name, after)
		}
	}
}

// TestDirectIPv6Line — строка журнала о шлюзе IPv6: итог проверки, режим и что он значит для приложений.
func TestDirectIPv6Line(t *testing.T) {
	s := singbox.Spec{IPv6: true, Routing: nativev1.Routing{Final: "direct"}}
	line := directIPv6Line(s, "dial udp: connect: network is unreachable")
	for _, want := range []string{"ipv6 outside the tunnel: none", "ipv6_gate=except_vpn_networks", "refused at setup", "(dial udp"} {
		if !strings.Contains(line, want) {
			t.Errorf("line %q misses %q", line, want)
		}
	}
	s.DirectIPv6 = true
	if line := directIPv6Line(s, ""); !strings.Contains(line, "ipv6 outside the tunnel: yes; ipv6_gate=off") || strings.HasSuffix(line, ")") {
		t.Errorf("line %q", line)
	}
}

// probePlatform — платформа проверки IPv6 мимо туннеля: protect принимает сокет или нет (сети мимо туннеля нет).
type probePlatform struct {
	protect bool
	calls   int
	lines   []string
}

func (p *probePlatform) Protect(uintptr) bool { p.calls++; return p.protect }
func (p *probePlatform) Log(level, message string) {
	p.lines = append(p.lines, level+" "+message)
}
func (p *probePlatform) Resolve(context.Context, string) ([]netip.Addr, error) { return nil, nil }

// TestCheckDirectIPv6 — смена сети: IPv6 мимо туннеля пропал — шлюз меняется (вызывающий перезапускает sing-box),
// строка в журнале; тот же итог ещё раз — ничего не меняется; туннель без IPv6 — шлюз «all» при любом итоге, перезапуска нет.
func TestCheckDirectIPv6(t *testing.T) {
	p := &probePlatform{}
	ok, why := probeDirectIPv6(context.Background(), p)
	if ok || why == "" {
		t.Fatalf("probe without a protected socket: %t %q", ok, why)
	}
	tn := &Tunnel{p: p, spec: singbox.Spec{IPv6: true, DirectIPv6: true, Routing: nativev1.Routing{Final: "vpn"}}}
	if !tn.checkDirectIPv6(context.Background(), "network changed") || tn.spec.DirectIPv6 {
		t.Fatalf("ipv6 outside lost: gate is not changed (%+v)", tn.spec)
	}
	if last := p.lines[len(p.lines)-1]; !strings.Contains(last, "network changed: ipv6 outside the tunnel: none; ipv6_gate=direct_networks") {
		t.Fatalf("journal: %q", last)
	}
	if tn.checkDirectIPv6(context.Background(), "network changed") {
		t.Fatal("the same result changed the gate")
	}
	tn.spec.IPv6, tn.spec.DirectIPv6 = false, true
	if tn.checkDirectIPv6(context.Background(), "network changed") {
		t.Fatal("tunnel without ipv6: the gate is all either way, no restart")
	}
}
