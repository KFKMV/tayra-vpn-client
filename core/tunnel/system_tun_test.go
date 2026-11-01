package tunnel

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// TestSystemTunSpec — TUN Windows (sing-box создаёт Wintun сам): tun_exclude ленты становится route_exclude_address без
// сетей, которые идут в TUN всегда (сеть TUN и peer.tunnel_net — как в плане Android), в конфиге — auto_route и явный
// strict_route: false; без SystemTun (Android) этих ключей в конфиге нет.
func TestSystemTunSpec(t *testing.T) {
	f := nativev1.Feed{Config: nativev1.Config{Settings: &nativev1.AppSettings{Routing: nativev1.Routing{Mode: "all",
		Apps: nativev1.Apps{Mode: "all"}, Final: "vpn",
		TunExclude: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.1.0/24"}}},
		Nodes: []nativev1.Node{{Name: "n1", Endpoints: []nativev1.Endpoint{{Peer: &nativev1.WGPeer{TunnelNet: "10.168.3.0/24"}}}}}}}
	st, err := SystemTunSpec(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.InterfaceName != TunInterfaceName || st.RouteAddress != nil {
		t.Errorf("system tun %+v", st)
	}
	for _, in := range []string{"10.168.3.0/24", "172.19.0.0/30"} {
		p := netip.MustParsePrefix(in)
		for _, c := range st.RouteExclude {
			if netip.MustParsePrefix(c).Overlaps(p) {
				t.Errorf("route exclude %s overlaps the always tunneled %s", c, in)
			}
		}
	}
	for _, out := range []string{"10.0.0.0/9", "192.168.1.0/24", "172.20.0.0/14"} {
		if !slices.Contains(st.RouteExclude, out) {
			t.Errorf("route exclude %v misses %s", st.RouteExclude, out)
		}
	}
	spec := singbox.Spec{MTU: TunMTU, Inet4: TunInet4, Inet6: TunInet6, Routing: f.Config.Settings.Routing,
		DNS: mustDNS(t, "https://1.1.1.1/dns-query"), CacheDir: t.TempDir(), LogLevel: "warn",
		Entries: []singbox.Entry{{Tag: "ep-0", Outbound: fakeDialer{}}}, Selected: "ep-0"}
	android, err := singbox.Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(android) //nolint:errcheck // карта из строк и чисел кодируется всегда
	for _, k := range []string{"auto_route", "strict_route", "interface_name", "route_exclude_address", "route_address"} {
		if strings.Contains(string(b), k) {
			t.Errorf("android config has %s: %s", k, b)
		}
	}
	spec.SystemTun = st
	win, err := singbox.Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(win) //nolint:errcheck // то же
	for _, part := range []string{`"auto_route":true`, `"strict_route":false`, `"interface_name":"Tayra"`,
		`"route_exclude_address":["10.0.0.0/9"`} {
		if !strings.Contains(string(b), part) {
			t.Errorf("windows config misses %s: %s", part, b)
		}
	}
	if err := singbox.Validate(spec); err != nil {
		t.Errorf("sing-box does not parse the windows tun: %v", err)
	}
	spec.SystemTun = &singbox.SystemTun{InterfaceName: "Tayra", RouteExclude: []string{"bad"}}
	if _, err := singbox.Config(spec); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Errorf("bad route exclude: %v", err)
	}
	if _, err := SystemTunSpec(nativev1.Feed{}, nil); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
		t.Errorf("feed without settings: %v", err)
	}
}
