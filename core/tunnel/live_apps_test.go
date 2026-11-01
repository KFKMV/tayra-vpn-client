//go:build linux

// Живой тест — только Linux: сетевое пространство имён, TUN по дескриптору и метка сокета (SO_MARK).

package tunnel

// Живой тест приложений мимо VPN «напрямую через Tayra» (решение владельца 28.10.2026; VPN-system docs/04, «Приложения
// мимо VPN: напрямую через Tayra или скрыть VPN»; docs/07-configuration.md). Окружение — то же, что у
// TestLiveProfiles (live_test.go): TUN, настоящий sing-box, серверы профилей на 127.0.0.1, protect — меткой.
//
// Владельца соединения на Linux, как на Android, называет служба (Platform.ConnectionOwner, getConnectionOwnerUid):
// здесь — по порту источника. Клиент теста открывает сокеты с портами из диапазонов приложений: ownDirectPorts —
// «приложение мимо VPN», ownVPNPorts — «приложение через VPN», ownSelfPorts — само приложение Tayra; остальные порты
// (обычный клиент системы) владельца не имеют — как соединение, для которого Android uid не вернул.
//
// Проверяется:
//   - соединения приложения «напрямую» уходят direct, даже если сайт в правиле vpn; приложения через VPN — в VPN;
//   - DNS приложения «напрямую» — DNS сети телефона (Platform.Resolve), без AAAA; у приложений через VPN — резолвер
//     туннеля;
//   - выключенный «Доступ к локальной сети без VPN»: частная сеть приложению «напрямую» закрыта (reject), приложению
//     через VPN — в VPN; включённый — напрямую обоим;
//   - «Только выбранные приложения через VPN»: «напрямую» — все остальные с известным владельцем, кроме своего
//     приложения; владелец не нашёлся — соединение в VPN, а не мимо него.
//
// Системное исключение («скрыть VPN», Builder.addDisallowedApplication) здесь не проверить — это Android: его план
// проверяют TestAppsRoute и unit-тесты службы (TayraVpnServiceAppsTest).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

const (
	// lanIP — «устройство локальной сети» (10.0.0.0/8): на lo, отвечает "direct"; через VPN его адрес нода ведёт в
	// target ("vpn").
	lanIP = "10.77.0.1"
	// geoHost — имя, которое знает только DNS сети телефона (labAppsPlatform.Resolve): у резолвера туннеля его нет.
	geoHost = "geo.lab"
	// Пакеты теста.
	pkgDirect = "com.lab.direct"
	pkgVPN    = "com.lab.vpn"
	pkgHidden = "com.lab.hidden"
	pkgOwn    = "com.tayravpn.app"
)

// Порты источника «приложений» (вне 20000-20099: ответы на них идут обычным путём через TUN).
const (
	ownDirectPorts = 21000
	ownVPNPorts    = 22000
	ownSelfPorts   = 23000
	ownPortsSize   = 1000
)

// labAppsPlatform — labPlatform с владельцем соединения по порту источника и DNS сети телефона, который знает geoHost и
// directHost.
type labAppsPlatform struct {
	labPlatform
	owners atomic.Int64
}

func (p *labAppsPlatform) ConnectionOwner(_ string, source, _ netip.AddrPort) ([]string, error) {
	p.owners.Add(1)
	switch port := int(source.Port()); {
	case port >= ownDirectPorts && port < ownDirectPorts+ownPortsSize:
		return []string{pkgDirect}, nil
	case port >= ownVPNPorts && port < ownVPNPorts+ownPortsSize:
		return []string{pkgVPN}, nil
	case port >= ownSelfPorts && port < ownSelfPorts+ownPortsSize:
		return []string{pkgOwn}, nil
	}
	return nil, errors.New("connection owner: no uid for this socket")
}

func (p *labAppsPlatform) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	switch host {
	case geoHost:
		return []netip.Addr{netip.MustParseAddr(directIP), netip.MustParseAddr("2001:db8::77")}, nil
	case directHost:
		return []netip.Addr{netip.MustParseAddr(directHostIP)}, nil
	}
	return p.labPlatform.Resolve(ctx, host)
}

// appClient — HTTP и DNS «приложения»: сокеты с портами из диапазона base (base 0 — обычный клиент без владельца).
type appClient struct {
	base int
	next atomic.Int64
}

func (a *appClient) port() int {
	if a.base == 0 {
		return 0
	}
	return a.base + int(a.next.Add(1)%ownPortsSize)
}

func (a *appClient) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, LocalAddr: &net.TCPAddr{Port: a.port()}}
}

func (a *appClient) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{LocalAddr: &net.UDPAddr{Port: a.port()}}
		return d.DialContext(ctx, "udp", net.JoinHostPort(TunDNS.String(), "53"))
	}}
}

// get — GET url по имени (DNS этого приложения) или адресу; ответ "direct" или "vpn".
func (a *appClient) get(url string) (string, error) {
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if _, err := netip.ParseAddr(host); err != nil {
				addrs, err := a.resolver().LookupNetIP(ctx, "ip4", host)
				if err != nil {
					return nil, err
				}
				host = addrs[0].String()
			}
			return a.dialer().DialContext(ctx, "tcp", net.JoinHostPort(host, port))
		}}}
	return fetch(c, url)
}

func TestLiveProfilesDirectApps(t *testing.T) {
	if os.Getenv("TAYRA_NETNS") != "1" {
		reexecInNetns(t)
		return
	}
	liveDirectApps(t)
}

func liveDirectApps(t *testing.T) {
	fd := setupNetns(t)
	k := newKeys(t)
	startLab(t, k)
	run(t, "ip", "addr", "add", lanIP+"/32", "dev", "lo")
	l, err := net.Listen("tcp", net.JoinHostPort(lanIP, strconv.Itoa(directPort)))
	if err != nil {
		t.Fatal(err)
	}
	serve(t, l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }))

	p := &labAppsPlatform{}
	opts := Options{DNS: "udp://" + labDNS + ":53", WGPrivateKey: k.awgClientPriv, CacheDir: t.TempDir(),
		LogLevel: cmpOr(os.Getenv("TAYRA_LIVE_LOG"), "warn"), Network: NetworkOptions{Name: "lo", Index: 1, Type: "other"},
		Endpoint: "lab-1/vless-reality", OwnPackage: pkgOwn}
	direct, vpn, own, nobody := &appClient{base: ownDirectPorts}, &appClient{base: ownVPNPorts}, &appClient{base: ownSelfPorts}, &appClient{}
	privateNets := []string{"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
		"fc00::/7", "fe80::/10", "ff00::/8"}
	var report []string
	for _, c := range []struct {
		name string
		apps nativev1.Apps
		lan  bool
	}{
		{"bypass, lan off", nativev1.Apps{Mode: "bypass", List: []string{pkgDirect, pkgHidden}, Hidden: []string{pkgHidden}}, false},
		{"bypass, lan on", nativev1.Apps{Mode: "bypass", List: []string{pkgDirect, pkgHidden}, Hidden: []string{pkgHidden}}, true},
		{"only, lan off", nativev1.Apps{Mode: "only", List: []string{pkgVPN}, Hidden: []string{pkgHidden}}, false},
	} {
		cfg := labFeed(k)
		kill := false
		c.apps.Blocked, c.apps.KillSwitch = []string{}, &kill
		// Сайт directHost — в правиле vpn: к приложениям «напрямую» правила сайтов не применяются.
		r := nativev1.Routing{Mode: "all", Apps: c.apps, TunExclude: []string{},
			Rules: []nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{directHost}}}, Final: "vpn"}
		if c.lan {
			r.TunExclude = privateNets
		}
		cfg.Settings = &nativev1.AppSettings{LANBypass: c.lan, Protocol: "auto", Routing: r}
		feed, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tn, err := Start(context.Background(), fd, feed, opts, p)
		if err != nil {
			t.Fatalf("%s: start: %v", c.name, err)
		}
		var fails []string
		check := func(what, got string, err error, want string) {
			if err != nil || got != want {
				fails = append(fails, fmt.Sprintf("%s: %q %v, want %q", what, got, err, want))
			}
		}
		where := fmt.Sprintf("http://%s:%d/where", directIP, directPort)
		got, err := direct.get(where)
		check("direct app by address", got, err, "direct")
		// При bypass pkgVPN — обычное приложение через VPN, при only — выбранное через VPN.
		got, err = vpn.get(where)
		check("vpn app by address", got, err, "vpn")
		got, err = direct.get(fmt.Sprintf("http://%s:%d/where", directHost, directPort))
		check("direct app, site in a vpn rule", got, err, "direct")
		got, err = own.get(where)
		check("own app", got, err, "vpn")
		// Владелец не нашёлся: не «напрямую», а по остальным правилам — в VPN.
		got, err = nobody.get(where)
		check("no owner", got, err, "vpn")
		// DNS: geo.lab знает только сеть телефона; AAAA приложению «напрямую» не отдаются.
		if addrs, err := direct.resolver().LookupNetIP(context.Background(), "ip4", geoHost); err != nil || len(addrs) != 1 ||
			addrs[0].String() != directIP {
			fails = append(fails, fmt.Sprintf("direct app dns %s: %v %v, want %s from the phone network", geoHost, addrs, err, directIP))
		}
		if addrs, err := direct.resolver().LookupNetIP(context.Background(), "ip6", geoHost); err == nil && len(addrs) > 0 {
			fails = append(fails, fmt.Sprintf("direct app AAAA %s: %v, want none", geoHost, addrs))
		}
		if addrs, err := vpn.resolver().LookupNetIP(context.Background(), "ip4", geoHost); err == nil && len(addrs) > 0 {
			fails = append(fails, fmt.Sprintf("vpn app dns %s: %v, the tunnel resolver does not know it", geoHost, addrs))
		}
		// Локальная сеть.
		lan := fmt.Sprintf("http://%s:%d/where", lanIP, directPort)
		got, err = direct.get(lan)
		if c.lan {
			check("direct app, lan on", got, err, "direct")
		} else if err == nil {
			fails = append(fails, fmt.Sprintf("direct app, lan off: %q passed, the local network must be closed", got))
		} else {
			report = append(report, fmt.Sprintf("%s: direct app to the local network is rejected: %v", c.name, err))
		}
		got, err = vpn.get(lan)
		check("vpn app, lan", got, err, map[bool]string{true: "direct", false: "vpn"}[c.lan])
		if err := tn.Close(); err != nil {
			t.Errorf("%s: close: %v", c.name, err)
		}
		if len(fails) > 0 {
			t.Errorf("%s:\n  %s", c.name, strings.Join(fails, "\n  "))
		} else {
			report = append(report, c.name+": apps directly through tayra go direct with the phone network dns, the others by the rules")
		}
	}
	if p.owners.Load() == 0 {
		t.Error("the connection owner was never asked")
	}
	p.mu.Lock()
	for _, l := range p.logs {
		t.Log("journal: " + l)
	}
	p.mu.Unlock()
	for _, r := range report {
		t.Log(r)
	}
}
