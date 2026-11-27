package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go4.org/netipx"

	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/awg"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/engine/xray"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Секреты образцов ленты: ни один не должен попасть в текст ошибки или журнал.
var sampleSecrets = []string{"example.net", "example.com", "11111111-2222", "BwcHBwcH", "pppppppp", "AwMDAwMD", "CQkJCQkJ"}

func sample(t *testing.T, name string) nativev1.Feed {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", name))
	if err != nil {
		t.Fatal(err)
	}
	f, err := nativev1.ParseStrict(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func wgKey(t *testing.T) string {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k)
}

// TestRegistry — каждый движок и профиль контракта обслуживает ровно один адаптер, кроме явной замены (Info.Takes):
// Trojan — у sing-box на всех транспортах, кроме XHTTP, у Xray — только XHTTP; ядра встроены.
func TestRegistry(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	taken := map[string]bool{}
	for _, a := range r.Adapters() {
		for _, tk := range a.Info().Takes {
			taken[tk.Profile] = true
		}
	}
	for _, a := range r.Adapters() {
		info := a.Info()
		if info.Module == "" || info.Version == "" || info.License == "" || !info.Built {
			t.Errorf("adapter %s: %+v (built without tags %s?)", info.Name, info, singbox.BuildTags)
		}
		for _, p := range info.Profiles {
			if prev, ok := seen[p]; ok && !taken[p] {
				t.Errorf("profile %s served by %s and %s", p, prev, info.Name)
			}
			seen[p] = info.Name
		}
	}
	for network, want := range map[string]string{"": "sing-box", "raw": "sing-box", "tcp": "sing-box", "ws": "sing-box",
		"grpc": "sing-box", "httpupgrade": "sing-box", "xhttp": "xray"} {
		e := nativev1.Endpoint{Engine: nativev1.EngineXray, Profile: nativev1.ProfileTrojan,
			Endpoint: nativev1.Connection{Protocol: "trojan", Network: network}}
		a, tk, err := r.Route(e)
		if err != nil || a.Info().Name != want || (tk != nil) != (want == "sing-box") {
			t.Errorf("trojan %q: %v %+v %v, want %s", network, a, tk, err, want)
		}
	}
	for _, e := range nativev1.KnownEngines {
		if _, err := r.Lookup(e); err != nil {
			t.Errorf("engine %s: %v", e, err)
		}
	}
	// Shadowsocks без ShadowTLS у Xray ещё не собран — явный profile_unsupported, а не тихий пропуск.
	missing := []string{}
	for _, p := range nativev1.KnownProfiles {
		if _, ok := seen[p]; !ok {
			missing = append(missing, p)
		}
	}
	if strings.Join(missing, ",") != nativev1.ProfileShadowsocks {
		t.Errorf("profiles without an adapter: %v", missing)
	}
	if code := coreerr.Code(r.Check(nativev1.Endpoint{Engine: nativev1.EngineXray, Profile: nativev1.ProfileShadowsocks})); code != coreerr.ProfileUnsupported {
		t.Errorf("xray shadowsocks: %q", code)
	}
}

// TestGoModPins — go.mod требует ядра строго тех версий, что в versions.go и docs/02-engines.md (как на нодах).
func TestGoModPins(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	mod := string(b)
	for _, line := range []string{engine.SingBoxModule + " " + engine.SingBoxVersion, engine.XrayModule + " " + engine.XrayVersion,
		engine.AmneziaWGModule + " " + engine.AmneziaWGVersion} {
		if !strings.Contains(mod, "\t"+line+"\n") {
			t.Errorf("go.mod does not require %s", line)
		}
	}
}

// TestPlan — план TUN по ленте: маршруты для Android 13+ и маршруты-дополнение для 10–12 покрывают одно и то же
// пространство адресов: всё, кроме tun_exclude, плюс сеть TUN и сеть туннеля пользователя.
func TestPlan(t *testing.T) {
	f := sample(t, "native-v1-app-awg-peer.json")
	p, err := Plan(f)
	if err != nil {
		t.Fatal(err)
	}
	if p.Address4 != "172.19.0.1/30" || p.DNS != "172.19.0.2" || p.MTU != TunMTU || p.AppsMode != "all" {
		t.Errorf("plan: %+v", p)
	}
	for _, r := range []string{"0.0.0.0/0", "::/0", "172.19.0.0/30", "10.168.3.0/24"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("routes miss %s: %v", r, p.Routes)
		}
	}
	if !slices.Equal(p.Exclude, f.Config.Settings.Routing.TunExclude) {
		t.Errorf("exclude: %v", p.Exclude)
	}
	var legacy, excluded, always netipx.IPSetBuilder
	for _, s := range p.LegacyRoutes {
		legacy.AddPrefix(netip.MustParsePrefix(s))
	}
	for _, s := range p.Exclude {
		excluded.AddPrefix(netip.MustParsePrefix(s))
	}
	for _, s := range []string{"172.19.0.0/30", "fdfe:dcba:9876::/126", "10.168.3.0/24"} {
		always.AddPrefix(netip.MustParsePrefix(s))
	}
	ls, _ := legacy.IPSet()   //nolint:errcheck // IPSet без ошибок построения
	es, _ := excluded.IPSet() //nolint:errcheck // то же
	as, _ := always.IPSet()   //nolint:errcheck // то же
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "10.0.0.1", "10.168.3.1", "10.168.4.1", "172.19.0.2", "172.20.0.1",
		"192.168.1.1", "100.64.0.1", "224.0.0.1", "255.255.255.255", "2001:db8::1", "fe80::1", "fdfe:dcba:9876::2", "fd00::1"} {
		ip := netip.MustParseAddr(s)
		want := !es.Contains(ip) || as.Contains(ip)
		if ls.Contains(ip) != want {
			t.Errorf("legacy routes: %s covered=%t, want %t", s, ls.Contains(ip), want)
		}
	}
	// apps: only с пустым списком — ошибка, а не «все приложения через VPN».
	f.Config.Settings.Routing.Apps = nativev1.Apps{Mode: "only"}
	if _, err := Plan(f); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Errorf("only without apps: %v", err)
	}
}

// TestBuildConfigsFromSamples — каждый вход образцов ленты собирается в конфиг своего движка, и движок его принимает:
// Xray — свой разбор JSON и Build, amneziawg-go — UAPI, sing-box — конфиг туннеля целиком через его разбор с теми же
// реестрами, что при запуске. Ошибки и конфиги туннеля не несут секретов в журнал.
func TestBuildConfigsFromSamples(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	server := netip.MustParseAddrPort("203.0.113.10:443")
	var got []string
	for _, name := range []string{"native-v1-app-trojan-pinned.json", "native-v1-app-awg-peer.json", "native-v1-app-tuic-anytls.json"} {
		f := sample(t, name)
		spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: f.Config.Settings.Routing,
			DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn"}
		for _, n := range f.Config.Nodes {
			for _, e := range n.Endpoints {
				if err := r.Check(e); err != nil {
					t.Errorf("%s %s/%s: %v", name, n.Name, e.Profile, err)
					continue
				}
				cfg := engine.OutboundConfig{Node: n, Endpoint: e, Server: netip.AddrPortFrom(server.Addr(), uint16(e.Endpoint.Port)),
					PrivateKey: wgKey(t), Protector: allow{}, Log: discard{}}
				tag := singbox.EntryTag(len(spec.Entries))
				a, _, err := r.Route(e)
				if err != nil {
					t.Fatal(err)
				}
				switch a.Info().Name {
				case "xray":
					b, err := xray.ConfigJSON(cfg)
					if err != nil {
						t.Fatal(err)
					}
					c, err := serial.DecodeJSONConfig(bytes.NewReader(b))
					if err != nil {
						t.Fatalf("%s: xray json: %v", e.Profile, err)
					}
					if _, err := c.Build(); err != nil {
						t.Fatalf("%s: xray build: %v", e.Profile, err)
					}
					if bytes.Contains(b, []byte("example.net\",\"port")) || !bytes.Contains(b, []byte("203.0.113.10")) {
						t.Errorf("%s: xray must dial the resolved address: %s", e.Profile, b)
					}
					spec.Entries = append(spec.Entries, singbox.Entry{Tag: tag, Outbound: fakeDialer{}})
				case "amneziawg":
					u, err := awg.UAPI(cfg)
					if err != nil {
						t.Fatal(err)
					}
					for _, want := range []string{"jc=6\n", "jmin=40\n", "jmax=80\n", "endpoint=203.0.113.10:51822\n",
						"persistent_keepalive_interval=25\n", "allowed_ip=0.0.0.0/0\n", "allowed_ip=::/0\n"} {
						if !strings.Contains(u, want) {
							t.Errorf("uapi misses %q", want)
						}
					}
					spec.Entries = append(spec.Entries, singbox.Entry{Tag: tag, Outbound: fakeDialer{}})
				case "sing-box":
					o, err := (singbox.Adapter{}).NewOutbound(context.Background(), cfg)
					if err != nil {
						t.Fatal(err)
					}
					obs, err := o.(engine.ConfigOutbound).SingBoxOutbounds(tag)
					if err != nil {
						t.Fatal(err)
					}
					b, _ := json.Marshal(obs) //nolint:errcheck // карта из строк и чисел кодируется всегда
					checkSingBoxOutbound(t, name, e, string(b))
					spec.Entries = append(spec.Entries, singbox.Entry{Tag: tag, Outbound: o})
				default:
					t.Fatalf("%s: adapter %s", e.Profile, a.Info().Name)
				}
				got = append(got, e.Profile+"@"+a.Info().Name)
			}
		}
		spec.Selected = spec.Entries[0].Tag
		for _, v6 := range []bool{true, false} {
			spec.IPv6 = v6
			if err := singbox.Validate(spec); err != nil {
				t.Fatalf("%s ipv6=%t: %v", name, v6, err)
			}
		}
	}
	want := "vless_reality@xray vless_xhttp@xray trojan@sing-box hysteria2@xray ss_shadowtls@sing-box " +
		"vless_reality@xray vless_xhttp@xray trojan@sing-box hysteria2@xray amneziawg@amneziawg ss_shadowtls@sing-box " +
		"vless_reality@xray tuic@sing-box anytls@sing-box ss_shadowtls@sing-box"
	if strings.Join(got, " ") != want {
		t.Errorf("built: %s", strings.Join(got, " "))
	}
}

// checkSingBoxOutbound — выходы sing-box образца: Trojan по WebSocket с TLS ноды и uTLS; ShadowTLS — UoT из ленты
// (образец awg-peer — с udp_over_tcp 2), без него — вход только TCP.
func checkSingBoxOutbound(t *testing.T, sample string, e nativev1.Endpoint, s string) {
	t.Helper()
	var want, not []string
	switch e.Profile {
	case nativev1.ProfileTrojan:
		want = []string{`"type":"trojan"`, `"server":"203.0.113.10"`, `"server_port":8443`, `"server_name":"de.example.net"`,
			`"utls":{"enabled":true,"fingerprint":"chrome"}`, `"transport":{"headers":{"Host":"de.example.net"},"path":"/t","type":"ws"}`}
	case nativev1.ProfileTUIC:
		// Как вход sing-box ноды (VPN-system nodeagent, singBoxPanelConfig): uuid и пароль — UUID устройства, bbr, ALPN h3.
		want = []string{`"type":"tuic"`, `"server_port":24005`, `"uuid":"11111111-2222-3333-4444-555555555555"`,
			`"password":"11111111-2222-3333-4444-555555555555"`, `"congestion_control":"bbr"`, `"alpn":["h3"]`,
			`"server_name":"edge3x.k7fq2m.example.com"`}
		not = []string{`utls`, `insecure`}
	case nativev1.ProfileAnyTLS:
		want = []string{`"type":"anytls"`, `"server_port":24006`, `"password":"11111111-2222-3333-4444-555555555555"`,
			`"server_name":"edge3x.k7fq2m.example.com"`}
		not = []string{`insecure`}
	case nativev1.ProfileSSShadowTLS:
		if e.Endpoint.UDPOverTCP == nativev1.UDPOverTCPVersion {
			want, not = []string{`"udp_over_tcp":{"enabled":true,"version":2}`}, []string{`"network"`}
		} else {
			want, not = []string{`"network":"tcp"`}, []string{`udp_over_tcp`}
		}
	}
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s %s: sing-box outbound misses %s: %s", sample, e.Profile, w, s)
		}
	}
	for _, w := range not {
		if strings.Contains(s, w) {
			t.Errorf("%s %s: sing-box outbound has %s: %s", sample, e.Profile, w, s)
		}
	}
}

// TestTrojanSingBoxTransports — Trojan на каждом транспорте, который панель выдаёт и который берёт sing-box
// (TrojanTakeover), собирается и проходит разбор sing-box; XHTTP и неполные входы — endpoint_invalid или Xray.
func TestTrojanSingBoxTransports(t *testing.T) {
	f := sample(t, "native-v1-app-trojan-pinned.json")
	base := f.Config.Nodes[0].Endpoints[2]
	if base.Profile != nativev1.ProfileTrojan {
		t.Fatalf("sample endpoint 2: %s", base.Profile)
	}
	server := netip.MustParseAddrPort("203.0.113.10:8443")
	for network, want := range map[string]string{
		"raw":         `"tls":{`,
		"tcp":         `"tls":{`,
		"ws":          `"type":"ws"`,
		"grpc":        `"transport":{"service_name":"tun","type":"grpc"}`,
		"httpupgrade": `"transport":{"host":"cdn.example.net","path":"/t","type":"httpupgrade"}`,
	} {
		e := base
		e.Endpoint.Network, e.Endpoint.ServiceName, e.Endpoint.HTTPHost = network, "tun", "cdn.example.net"
		o, err := (singbox.Adapter{}).NewOutbound(context.Background(), engine.OutboundConfig{Endpoint: e, Server: server})
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		obs, err := o.(engine.ConfigOutbound).SingBoxOutbounds("ep-0")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(obs) //nolint:errcheck // карта из строк и чисел кодируется всегда
		if !strings.Contains(string(b), want) || ((network == "raw" || network == "tcp") && strings.Contains(string(b), "transport")) {
			t.Errorf("%s: %s", network, b)
		}
		spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: f.Config.Settings.Routing,
			DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn",
			Entries: []singbox.Entry{{Tag: "ep-0", Outbound: o}}, Selected: "ep-0"}
		if err := singbox.Validate(spec); err != nil {
			t.Errorf("%s: sing-box rejects the config: %v", network, err)
		}
	}
	for name, change := range map[string]func(*nativev1.Endpoint){
		"xhttp":    func(e *nativev1.Endpoint) { e.Endpoint.Network = "xhttp" },
		"reality":  func(e *nativev1.Endpoint) { e.Endpoint.Security = "reality" },
		"no grpc":  func(e *nativev1.Endpoint) { e.Endpoint.Network, e.Endpoint.ServiceName = "grpc", "" },
		"flow":     func(e *nativev1.Endpoint) { e.Endpoint.Flow = "xtls-rprx-vision" },
		"protocol": func(e *nativev1.Endpoint) { e.Endpoint.Protocol = "vless" },
	} {
		e := base
		change(&e)
		if code := coreerr.Code((singbox.Adapter{}).Check(e)); code != coreerr.EndpointInvalid && code != coreerr.ProfileUnsupported {
			t.Errorf("%s: %q", name, code)
		}
	}
}

// TestTunnelConfig — правила маршрута в порядке плана (2.3), DNS через туннель, IPv6 отклоняется без выхода IPv6.
func TestTunnelConfig(t *testing.T) {
	routing := nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "all"}, TunExclude: []string{"192.168.0.0/16"},
		Rules: []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{"maps.example.com"}},
			{Outbound: "vpn", DomainSuffix: []string{"example.com"}}, {Outbound: "direct", IPCIDR: []string{"203.0.113.0/24"}}},
		Final: "vpn"}
	spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: routing,
		DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn",
		TunnelNets: []netip.Prefix{netip.MustParsePrefix("10.168.3.0/24")},
		Entries:    []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}, {Tag: "ep-1", Outbound: fakeDialer{}}}, Selected: "ep-1"}
	c, err := singbox.Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c) //nolint:errcheck // карта из строк и чисел кодируется всегда
	s := string(b)
	// Туннель без IPv6: шлюз IPv6 — до sniff (отказ по SYN, а не после рукопожатия), DNS по IPv6 — перехват.
	order := []string{`{"action":"hijack-dns","ip_version":6,"port":53},{"action":"reject","ip_version":6},{"action":"sniff"}`,
		`"action":"hijack-dns","mode":"or"`,
		`"action":"reject","ip_cidr":["172.19.0.0/30","fdfe:dcba:9876::/126"],"port":853`, `"outbound":"vpn","port":853`,
		`"ip_cidr":["10.168.3.0/24"],"outbound":"vpn"`,
		`"ip_cidr":["192.168.0.0/16"],"outbound":"direct"`, `"maps.example.com"`, `"domain_suffix":["example.com"],"outbound":"vpn"`,
		`"ip_cidr":["203.0.113.0/24"],"outbound":"direct"`}
	last := -1
	for _, part := range order {
		i := strings.Index(s, part)
		if i < 0 || i < last {
			t.Fatalf("rule %s out of order in %s", part, s)
		}
		last = i
	}
	for _, part := range []string{`"detour":"vpn"`, `"server":"1.1.1.1"`, `"path":"/dns-query"`, `"strategy":"ipv4_only"`,
		`"final":"vpn"`, `"default":"ep-1"`, `"stack":"gvisor"`, `"type":"tayra-bridge"`} {
		if !strings.Contains(s, part) {
			t.Errorf("config misses %s: %s", part, s)
		}
	}
	if strings.Contains(s, `"listen`) {
		t.Errorf("config has a listening inbound: %s", s)
	}
	// IPv6 в туннеле и у сети мимо туннеля — шлюза нет.
	spec.IPv6, spec.DirectIPv6 = true, true
	c, _ = singbox.Config(spec) //nolint:errcheck // тот же spec, что выше
	b, _ = json.Marshal(c)      //nolint:errcheck // то же
	if strings.Contains(string(b), `"ip_version":6`) || !strings.Contains(string(b), `"strategy":"prefer_ipv4"`) {
		t.Errorf("ipv6 tunnel: %s", b)
	}
	spec.DirectIPv6 = false
	spec.Routing.Final = "proxy"
	if _, err := singbox.Config(spec); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Errorf("unknown final: %v", err)
	}
	spec.Routing.Final, spec.Selected = "vpn", "ep-9"
	if _, err := singbox.Config(spec); coreerr.Code(err) != coreerr.EndpointNotFound {
		t.Errorf("unknown selected: %v", err)
	}
}

// TestTunnelConfigDirectAAAA — туннель с IPv6: AAAA получают только имена через VPN (ошибка 0.1.4: сайт «Мимо VPN»
// получал AAAA, Chrome шёл по IPv6 мимо VPN, а у Wi-Fi IPv6 нет). Правила DNS — в порядке правил маршрута; при final
// direct — и для всех остальных имён; туннель без IPv6 — правил нет (strategy ipv4_only).
func TestTunnelConfigDirectAAAA(t *testing.T) {
	rules := []nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{"maps.example.com"}},
		{Outbound: "direct", DomainSuffix: []string{"example.com"}}, {Outbound: "direct", IPCIDR: []string{"203.0.113.0/24"}}}
	dnsRules := func(final string, ipv6 bool) string {
		spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, IPv6: ipv6, DNS: mustDNS(t, "https://1.1.1.1/dns-query"),
			Routing:  nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "all"}, Rules: rules, Final: final},
			CacheDir: t.TempDir(), LogLevel: "warn", Entries: []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}}, Selected: "ep-0"}
		c, err := singbox.Config(spec)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(c["dns"].(map[string]any)["rules"]) //nolint:errcheck // список карт из строк
		return string(b)
	}
	vpnRule := `{"action":"route","domain_suffix":["maps.example.com"],"query_type":["AAAA"],"server":"dns-tunnel"}`
	directRule := `{"action":"predefined","domain_suffix":["example.com"],"query_type":["AAAA"],"rcode":"NOERROR"}`
	for _, c := range []struct {
		final string
		ipv6  bool
		want  string
	}{
		{"vpn", true, "[" + vpnRule + "," + directRule + "]"},
		{"direct", true, "[" + vpnRule + "," + directRule + `,{"action":"predefined","query_type":["AAAA"],"rcode":"NOERROR"}]`},
		{"direct", false, "null"},
		{"vpn", false, "null"},
	} {
		if got := dnsRules(c.final, c.ipv6); got != c.want {
			t.Errorf("final %s ipv6 %t: dns rules %s, want %s", c.final, c.ipv6, got, c.want)
		}
	}
}

func TestParseDNS(t *testing.T) {
	for in, want := range map[string]string{
		"https://1.1.1.1/dns-query":            "https 1.1.1.1:443 /dns-query",
		"https://[2606:4700::1111]:8443/q":     "https [2606:4700::1111]:8443 /q",
		"udp://9.9.9.9":                        "udp 9.9.9.9:53 ",
		"udp://198.18.0.53:5353":               "udp 198.18.0.53:5353 ",
		"https://cloudflare-dns.com/dns-query": "",
		"https://1.1.1.1":                      "",
		"tls://1.1.1.1":                        "",
		"https://1.1.1.1/dns-query?ct=x":       "",
		"udp://1.1.1.1:0":                      "",
		"https://user@1.1.1.1/dns-query":       "",
		"":                                     "",
	} {
		d, err := singbox.ParseDNS(in)
		got := ""
		if err == nil {
			got = d.Type + " " + d.Addr.String() + " " + d.Path
		} else if coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
			t.Errorf("%q: %v", in, err)
		}
		if got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestAWGParameters — параметры 3.1 в именах .conf → ключи UAPI; незнакомый параметр и ключ без устройства — ошибка
// с кодом, без значения ключа в тексте.
func TestAWGParameters(t *testing.T) {
	f := sample(t, "native-v1-app-awg-peer.json")
	e := f.Config.Nodes[0].Endpoints[4]
	hpk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	e.Endpoint.AWG.Parameters = map[string]string{"Jc": "4", "S1": "16", "S2": "16", "S3": "16", "S4": "16", "H1": "100-200",
		"I1": "<b 0xaabb><r 20>", "HeaderProtectionKey": hpk, "RandomTrailers": "on", "DisableCookies": "off"}
	cfg := engine.OutboundConfig{Endpoint: e, Server: netip.MustParseAddrPort("203.0.113.10:51822"), PrivateKey: wgKey(t)}
	u, err := awg.UAPI(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"jc=4\n", "s4=16\n", "h1=100-200\n", "i1=<b 0xaabb><r 20>\n", "random_trailers=true\n",
		"disable_cookies=false\n", "header_protection_key=" + strings.Repeat("07", 32) + "\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("uapi misses %q:\n%s", want, u)
		}
	}
	e.Endpoint.AWG.Parameters["PostUp"] = "touch /tmp/x"
	if _, err := awg.UAPI(engine.OutboundConfig{Endpoint: e, Server: cfg.Server, PrivateKey: cfg.PrivateKey}); coreerr.Code(err) != coreerr.EndpointInvalid {
		t.Errorf("unknown parameter: %v", err)
	}
	delete(e.Endpoint.AWG.Parameters, "PostUp")
	_, err = awg.UAPI(engine.OutboundConfig{Endpoint: e, Server: cfg.Server})
	if coreerr.Code(err) != coreerr.WGKeyMissing {
		t.Errorf("no key: %v", err)
	}
}

func mustDNS(t *testing.T, s string) singbox.DNSServer {
	t.Helper()
	d, err := singbox.ParseDNS(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type allow struct{}

func (allow) Protect(uintptr) bool { return true }

type discard struct{}

func (discard) Log(string, string) {}

type fakeDialer struct{ engine.Dialer }

func (fakeDialer) Close() error { return nil }

// TestBypassOneApp — полевой отчёт 0.1.3: «Выбранные приложения мимо VPN» с одним приложением. План TUN отдаёт службе
// только это приложение для addDisallowedApplication (остальные — в TUN), маршруты — весь интернет; в конфиге sing-box
// приложения не участвуют вовсе: final — vpn, сайты — по правилам ленты в её порядке («точнее — сильнее»).
func TestBypassOneApp(t *testing.T) {
	f := sample(t, "native-v1-app-trojan-pinned.json")
	f.Config.Settings.Routing = nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "bypass", List: []string{"org.telegram.messenger"}},
		TunExclude: []string{"192.168.0.0/16"},
		Rules: []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{"maps.google.com"}},
			{Outbound: "vpn", DomainSuffix: []string{"google.com"}}},
		Final: "vpn"}
	p, err := Plan(f)
	if err != nil {
		t.Fatal(err)
	}
	if p.AppsMode != "bypass" || !slices.Equal(p.Apps, []string{"org.telegram.messenger"}) ||
		!slices.Contains(p.Routes, "0.0.0.0/0") || !slices.Contains(p.Routes, "::/0") {
		t.Fatalf("plan: %+v", p)
	}
	spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: f.Config.Settings.Routing,
		DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn",
		Entries: []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}}, Selected: "ep-0"}
	c, err := singbox.Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c) //nolint:errcheck // карта из строк и чисел кодируется всегда
	s := string(b)
	if !strings.Contains(s, `"final":"vpn"`) || strings.Contains(s, "package_name") || strings.Contains(s, "org.telegram") {
		t.Fatalf("everything else must go through the vpn, apps are not in sing-box rules: %s", s)
	}
	if i, j := strings.Index(s, `"maps.google.com"`), strings.Index(s, `"domain_suffix":["google.com"],"outbound":"vpn"`); i < 0 || j < 0 || i > j {
		t.Fatalf("site rules out of order: %s", s)
	}
}

// TestBlockedApps — «Без интернета» и kill switch: при only блокируемые входят в TUN вместе с выбранными, при bypass
// уходят из «мимо VPN»; план блокирующего VPN (VPN не подключён) — по таблице BlockingFor; правило sing-box
// package_name → reject — первым, и только когда есть кого блокировать; без поиска владельца — отказ запуска.
func TestBlockedApps(t *testing.T) {
	f := sample(t, "native-v1-app-trojan-pinned.json")
	set := func(mode string, list, blocked []string, kill bool) TunPlan {
		t.Helper()
		k := kill
		f.Config.Settings.Routing.Apps = nativev1.Apps{Mode: mode, List: list, Blocked: blocked, KillSwitch: &k}
		p, err := Plan(f)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := set("only", []string{"a.vpn"}, []string{"b.blocked"}, false)
	if !slices.Equal(p.Apps, []string{"a.vpn", "b.blocked"}) || !slices.Equal(p.Blocked, []string{"b.blocked"}) || p.KillSwitch ||
		p.Blocking == nil || p.Blocking.Mode != BlockAllowed || !slices.Equal(p.Blocking.Apps, []string{"b.blocked"}) {
		t.Fatalf("only + blocked: %+v %+v", p, p.Blocking)
	}
	p = set("only", []string{"a.vpn"}, []string{"b.blocked"}, true)
	if p.Blocking.Mode != BlockAllowed || !slices.Equal(p.Blocking.Apps, []string{"a.vpn", "b.blocked"}) || !p.KillSwitch {
		t.Fatalf("only + kill switch: %+v", p.Blocking)
	}
	p = set("bypass", []string{"c.direct", "b.blocked"}, []string{"b.blocked"}, false)
	if !slices.Equal(p.Apps, []string{"c.direct"}) || p.Blocking.Mode != BlockAllowed {
		t.Fatalf("bypass + blocked: %+v", p)
	}
	p = set("bypass", []string{"c.direct"}, []string{"b.blocked"}, true)
	if p.Blocking.Mode != BlockDisallowed || !slices.Equal(p.Blocking.Apps, []string{"c.direct"}) {
		t.Fatalf("bypass + kill switch: %+v", p.Blocking)
	}
	p = set("all", []string{}, []string{}, true)
	if p.Blocking.Mode != BlockDisallowed || len(p.Blocking.Apps) != 0 {
		t.Fatalf("all + kill switch: %+v", p.Blocking)
	}
	if p = set("all", []string{}, []string{}, false); p.Blocking != nil {
		t.Fatalf("nothing to block: %+v", p.Blocking)
	}
	// Поля нет (панель старше): блокировать нечего, замечание в ленте.
	f.Config.Settings.Routing.Apps = nativev1.Apps{Mode: "all", List: []string{}}
	if p, err := Plan(f); err != nil || p.Blocking != nil || len(p.Blocked) != 0 || p.KillSwitch {
		t.Fatalf("old panel: %+v %v", p, err)
	}

	spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "all"}, Final: "vpn"},
		DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn",
		Entries: []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}}, Selected: "ep-0"}
	c, err := singbox.Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(c); strings.Contains(string(b), "package_name") { //nolint:errcheck // карта из строк кодируется всегда
		t.Fatalf("no blocked apps, no rule: %s", b)
	}
	spec.Blocked = []string{"b.blocked"}
	c, err = singbox.Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c) //nolint:errcheck // то же
	s := string(b)
	i, j := strings.Index(s, `{"action":"reject","package_name":["b.blocked"]}`), strings.Index(s, `"action":"sniff"`)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("reject rule must come first: %s", s)
	}
	if _, err := singbox.Start(context.Background(), singbox.StartOptions{Spec: spec, TunFD: 3, Protector: allow{}, Log: discard{},
		Network: singbox.NetworkInterface{Name: "wlan0", Index: 1, Type: "wifi"}}); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Fatalf("blocked apps without an owner finder: %v", err)
	}
}

// TestRoutingDoesNotDependOnTheEngine — полевой отчёт 0.1.7 (вход ca1-1/amneziawg, «Доступ к локальной сети без VPN»
// выключен, режим «Только выбранные сайты через VPN»): правила ленты действуют одинаково, какой бы вход ни был выбран —
// sing-box, Xray или AmneziaWG через мост. TUN всегда у sing-box, вход — только участник селектора vpn; раздел route
// конфига от выбранного входа не зависит. Частные сети ленты (правило vpn, VPN-system docs/04, п. 5) — после сетей
// туннеля пользователя и до final direct; сайты — раньше сетей. Конфиг проходит проверку настоящего sing-box (Validate).
func TestRoutingDoesNotDependOnTheEngine(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	f := sample(t, "native-v1-app-awg-peer.json")
	lan := []string{"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
		"fc00::/7", "fe80::/10", "ff00::/8"}
	routing := nativev1.Routing{Mode: "selected", Apps: nativev1.Apps{Mode: "bypass", List: []string{"org.example.bank"}},
		TunExclude: []string{},
		Rules: []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{"maps.example.com"}},
			{Outbound: "vpn", DomainSuffix: []string{"example.com"}}, {Outbound: "vpn", IPCIDR: lan}},
		Final: "direct"}
	nets, err := tunnelNets(f)
	if err != nil || len(nets) == 0 {
		t.Fatalf("sample tunnel nets %v %v", nets, err)
	}
	spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: routing, TunnelNets: nets,
		DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn"}
	adapters := map[string]string{}
	for _, n := range f.Config.Nodes {
		for _, e := range n.Endpoints {
			a, _, err := r.Route(e)
			if err != nil {
				t.Fatal(err)
			}
			tag := singbox.EntryTag(len(spec.Entries))
			var out engine.Outbound = fakeDialer{} // мост к Xray-core или amneziawg-go
			if a.Info().Name == "sing-box" {
				cfg := engine.OutboundConfig{Node: n, Endpoint: e, Server: netip.MustParseAddrPort("203.0.113.10:443"),
					PrivateKey: wgKey(t), Protector: allow{}, Log: discard{}}
				if out, err = (singbox.Adapter{}).NewOutbound(context.Background(), cfg); err != nil {
					t.Fatal(err)
				}
			}
			spec.Entries = append(spec.Entries, singbox.Entry{Tag: tag, Outbound: out})
			adapters[tag] = e.Profile + "@" + a.Info().Name
		}
	}
	var base string
	for _, e := range spec.Entries {
		spec.Selected = e.Tag
		c, err := singbox.Config(spec)
		if err != nil {
			t.Fatalf("%s: %v", adapters[e.Tag], err)
		}
		route, _ := json.Marshal(c["route"]) //nolint:errcheck // карта из строк кодируется всегда
		s := string(route)
		if base == "" {
			base = s
			order := []string{`"ip_cidr":["` + nets[0].String(), `"maps.example.com"`, `"domain_suffix":["example.com"],"outbound":"vpn"`,
				`"ip_cidr":["10.0.0.0/8",`}
			last := -1
			for _, part := range order {
				i := strings.Index(s, part)
				if i < 0 || i < last {
					t.Fatalf("rule %s out of order in %s", part, s)
				}
				last = i
			}
			if !strings.Contains(s, `"192.168.0.0/16","224.0.0.0/3","fc00::/7","fe80::/10","ff00::/8"],"outbound":"vpn"`) ||
				!strings.Contains(s, `"final":"direct"`) {
				t.Fatalf("private networks must go to the vpn selector: %s", s)
			}
		} else if s != base {
			t.Errorf("route of %s differs from the first entry:\n%s\n%s", adapters[e.Tag], s, base)
		}
		if err := singbox.Validate(spec); err != nil {
			t.Fatalf("%s: %v", adapters[e.Tag], err)
		}
	}
	if !slices.Contains(slices.Collect(maps.Values(adapters)), "amneziawg@amneziawg") {
		t.Fatalf("the sample must have an AmneziaWG entry: %v", adapters)
	}
}

// TestAppsRoute — приложения мимо VPN «напрямую через Tayra» или «скрыть VPN» (решение владельца 28.10.2026): план TUN
// отдаёт системе только скрытых (disallowed), остальные приложения мимо VPN остаются в TUN, и ядро ведёт их direct; панель
// без routing.apps.hidden — как раньше (все мимо VPN — системой). «Без интернета» всегда в TUN. Kill switch (BlockingFor)
// приложения мимо VPN не трогает ни тем, ни другим способом.
func TestAppsRoute(t *testing.T) {
	f := sample(t, "native-v1-app-trojan-pinned.json")
	kill := true
	plan := func(a nativev1.Apps) TunPlan {
		t.Helper()
		a.KillSwitch = &kill
		if a.Blocked == nil {
			a.Blocked = []string{}
		}
		f.Config.Settings.Routing.Apps = a
		p, err := Plan(f)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := plan(nativev1.Apps{Mode: "bypass", List: []string{"a.bank", "b.maps", "c.game"}, Hidden: []string{"a.bank"}, Blocked: []string{"c.game"}})
	if p.AppsSystem != AppsSystemDisallowed || !slices.Equal(p.Apps, []string{"a.bank"}) || !slices.Equal(p.ThroughTayra, []string{"b.maps"}) ||
		p.ThroughTayraOthers || len(p.VPNApps) != 0 {
		t.Fatalf("bypass: %+v", p)
	}
	// Kill switch: всё, кроме приложений мимо VPN (обоих видов).
	if p.Blocking.Mode != BlockDisallowed || !slices.Equal(p.Blocking.Apps, []string{"a.bank", "b.maps"}) {
		t.Fatalf("bypass kill switch: %+v", p.Blocking)
	}
	d := directApps(f.Config.Settings.Routing.Apps, "com.tayravpn.app")
	if !slices.Equal(d.Packages, []string{"b.maps"}) || d.Others {
		t.Fatalf("bypass direct: %+v", d)
	}
	// Своё приложение в «мимо VPN» (внесли в кабинете) — всё равно в VPN.
	f.Config.Settings.Routing.Apps.List = append(f.Config.Settings.Routing.Apps.List, "com.tayravpn.app")
	if d := directApps(f.Config.Settings.Routing.Apps, "com.tayravpn.app"); !slices.Equal(d.Packages, []string{"b.maps"}) {
		t.Fatalf("own app in the bypass list: %+v", d)
	}

	p = plan(nativev1.Apps{Mode: "only", List: []string{"org.telegram"}, Hidden: []string{"a.bank"}, Blocked: []string{"c.game"}})
	if p.AppsSystem != AppsSystemDisallowed || !slices.Equal(p.Apps, []string{"a.bank"}) || !p.ThroughTayraOthers ||
		len(p.ThroughTayra) != 0 || !slices.Equal(p.VPNApps, []string{"org.telegram"}) {
		t.Fatalf("only: %+v", p)
	}
	if p.Blocking.Mode != BlockAllowed || !slices.Equal(p.Blocking.Apps, []string{"org.telegram", "c.game"}) {
		t.Fatalf("only kill switch: %+v", p.Blocking)
	}
	d = directApps(f.Config.Settings.Routing.Apps, "com.tayravpn.app")
	if !d.Others || !slices.Equal(d.Except, []string{"org.telegram", "c.game", "com.tayravpn.app"}) {
		t.Fatalf("only direct: %+v", d)
	}

	// Панель без hidden — как раньше; замечание в ленте.
	p = plan(nativev1.Apps{Mode: "bypass", List: []string{"a.bank", "b.maps"}})
	if p.AppsSystem != AppsSystemDisallowed || !slices.Equal(p.Apps, []string{"a.bank", "b.maps"}) || len(p.ThroughTayra) != 0 {
		t.Fatalf("old panel bypass: %+v", p)
	}
	p = plan(nativev1.Apps{Mode: "only", List: []string{"org.telegram"}, Blocked: []string{"c.game"}})
	if p.AppsSystem != AppsSystemAllowed || !slices.Equal(p.Apps, []string{"org.telegram", "c.game"}) || p.ThroughTayraOthers {
		t.Fatalf("old panel only: %+v", p)
	}
	if d := directApps(f.Config.Settings.Routing.Apps, "com.tayravpn.app"); d.Active() {
		t.Fatalf("old panel: no direct apps, got %+v", d)
	}
	p = plan(nativev1.Apps{Mode: "all", List: []string{}, Hidden: []string{}})
	if p.AppsSystem != AppsSystemNone || len(p.Apps) != 0 || len(p.ThroughTayra) != 0 || p.ThroughTayraOthers {
		t.Fatalf("all: %+v", p)
	}
	if p.Blocking.Mode != BlockDisallowed || len(p.Blocking.Apps) != 0 {
		t.Fatalf("all kill switch: %+v", p.Blocking)
	}
	// «Скрыть VPN от приложений» при «все через VPN»: скрытых исключает система, остальные — в VPN, «напрямую» нет;
	// kill switch скрытых не трогает.
	p = plan(nativev1.Apps{Mode: "all", List: []string{}, Hidden: []string{"a.bank"}})
	if p.AppsSystem != AppsSystemDisallowed || !slices.Equal(p.Apps, []string{"a.bank"}) || len(p.ThroughTayra) != 0 || p.ThroughTayraOthers {
		t.Fatalf("all with hidden: %+v", p)
	}
	if p.Blocking.Mode != BlockDisallowed || !slices.Equal(p.Blocking.Apps, []string{"a.bank"}) {
		t.Fatalf("all with hidden kill switch: %+v", p.Blocking)
	}
	if d := directApps(f.Config.Settings.Routing.Apps, "com.tayravpn.app"); d.Active() {
		t.Fatalf("all with hidden: no direct apps, got %+v", d)
	}
	// Разбор ленты без hidden — замечание apps_hidden_missing (служба пишет его в журнал).
	f.Config.Settings.Routing.Apps = nativev1.Apps{Mode: "bypass", List: []string{"a.bank"}, Blocked: []string{}, KillSwitch: &kill}
	g, err := nativev1.Parse(mustJSON(t, f.Config))
	if err != nil || !slices.ContainsFunc(g.Notices, func(n nativev1.Notice) bool { return n.Code == nativev1.NoticeAppsHiddenMissing }) {
		t.Fatalf("no apps_hidden_missing notice: %v %v", g.Notices, err)
	}
}

// TestDirectAppsConfig — правила sing-box приложений «напрямую через Tayra»: после «Без интернета», DNS, IPv6, сетей
// туннеля и tun_exclude, до правил сайтов; частные сети при выключенном «Доступе к локальной сети» — reject (кроме сетей
// «Мимо VPN»); DNS — сервер сети телефона, без AAAA, до правил AAAA сайтов. При only — логическое правило «владелец
// известен и не из исключений». Конфиг проходит разбор настоящего sing-box (Validate), без резолвера сети — отказ запуска.
func TestDirectAppsConfig(t *testing.T) {
	spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, IPv6: true, DNS: mustDNS(t, "https://1.1.1.1/dns-query"),
		Routing: nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "bypass"}, TunExclude: []string{"192.168.1.0/24"},
			Rules: []nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{"example.com"}}}, Final: "vpn"},
		TunnelNets: []netip.Prefix{netip.MustParsePrefix("10.168.3.0/24")}, Blocked: []string{"c.game"},
		Direct:   singbox.DirectApps{Packages: []string{"b.maps"}},
		CacheDir: t.TempDir(), LogLevel: "warn", Entries: []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}}, Selected: "ep-0"}
	cfg := func() string {
		t.Helper()
		c, err := singbox.Config(spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := singbox.Validate(spec); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(c) //nolint:errcheck // карта из строк и чисел кодируется всегда
		return string(b)
	}
	s := cfg()
	// Без IPv6 у сети мимо туннеля: IPv6 приложения «напрямую» отклоняется по SYN (шлюз IPv6, до sniff).
	order := []string{`"package_name":["c.game"]`, `{"action":"hijack-dns","ip_version":6,"port":53}`,
		`{"action":"reject","ip_version":6,"package_name":["b.maps"]}`, `"action":"sniff"`, `"action":"hijack-dns","mode":"or"`,
		`"ip_cidr":["10.168.3.0/24"],"outbound":"vpn"`,
		`"ip_cidr":["192.168.1.0/24"],"outbound":"direct"`, `"action":"reject","ip_cidr":["10.0.0.0/8",`, `"outbound":"direct","package_name":["b.maps"]`,
		`"domain_suffix":["example.com"],"outbound":"vpn"`}
	last := -1
	for _, part := range order {
		i := strings.Index(s, part)
		if i < 0 || i < last {
			t.Fatalf("rule %s out of order in %s", part, s)
		}
		last = i
	}
	// Принтер «Мимо VPN» (192.168.1.0/24) приложениям «напрямую» не закрыт.
	if !strings.Contains(s, `"192.168.0.0/24","192.168.2.0/23"`) || strings.Contains(s, `"192.168.0.0/16","224.0.0.0/3"`) {
		t.Fatalf("private networks without the direct entry: %s", s)
	}
	c, _ := singbox.Config(spec)                                 //nolint:errcheck // тот же spec, что выше
	rules, _ := json.Marshal(c["dns"].(map[string]any)["rules"]) //nolint:errcheck // список карт из строк
	want := `[{"action":"predefined","package_name":["b.maps"],"query_type":["AAAA"],"rcode":"NOERROR"},` +
		`{"action":"route","package_name":["b.maps"],"server":"dns-network"},` +
		`{"action":"route","domain_suffix":["example.com"],"query_type":["AAAA"],"server":"dns-tunnel"}]`
	if string(rules) != want {
		t.Fatalf("dns rules %s, want %s", rules, want)
	}
	if !strings.Contains(s, `{"tag":"dns-network","type":"tayra-network"}`) {
		t.Fatalf("no network dns server: %s", s)
	}
	// Доступ к локальной сети включён — закрывать нечего.
	spec.LANBypass = true
	if s := cfg(); strings.Contains(s, `"action":"reject","ip_cidr":["10.0.0.0/8"`) {
		t.Fatalf("lan bypass on: %s", s)
	}
	// only: «владелец известен и не из исключений».
	spec.LANBypass, spec.Direct = false, singbox.DirectApps{Others: true, Except: []string{"org.telegram", "com.tayravpn.app"}}
	s = cfg()
	if !strings.Contains(s, `{"mode":"and","outbound":"direct","rules":[{"package_name_regex":["."]},{"invert":true,"package_name":["org.telegram","com.tayravpn.app"]}],"type":"logical"}`) {
		t.Fatalf("only: %s", s)
	}
	// Без приложений «напрямую» — ни правил, ни сервера.
	spec.Direct = singbox.DirectApps{}
	if s := cfg(); strings.Contains(s, "dns-network") || strings.Contains(s, "package_name_regex") {
		t.Fatalf("no direct apps: %s", s)
	}
	spec.Direct = singbox.DirectApps{Packages: []string{"b.maps"}}
	if _, err := singbox.Start(context.Background(), singbox.StartOptions{Spec: spec, TunFD: 3, Protector: allow{}, Log: discard{},
		Owner: ownerless{}, Network: singbox.NetworkInterface{Name: "wlan0", Index: 1, Type: "wifi"}}); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Fatalf("direct apps without the network dns: %v", err)
	}
	spec.Direct = singbox.DirectApps{Packages: []string{"c.game"}}
	if _, err := singbox.Config(spec); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Fatalf("blocked and direct at once: %v", err)
	}
}

type ownerless struct{}

func (ownerless) ConnectionOwner(string, netip.AddrPort, netip.AddrPort) ([]string, error) {
	return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "no owner")
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
