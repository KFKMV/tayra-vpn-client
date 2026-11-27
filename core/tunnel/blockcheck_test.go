package tunnel

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/blockcheck"
	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

func bcEntry(node, id, profile, ip string, c nativev1.Connection) *entry {
	c.ID = id
	return &entry{EndpointStatus: EndpointStatus{Key: Key(node, id), Node: node, Profile: profile},
		node: nativev1.Node{Name: node}, ep: nativev1.Endpoint{Profile: profile, Endpoint: c},
		server: netip.MustParseAddrPort(ip)}
}

func TestBlockTargetClasses(t *testing.T) {
	cases := []struct {
		e     *entry
		class string
		quic  bool
		udp   bool
	}{
		{bcEntry("de-1", "hysteria2", "hysteria2", "10.0.0.1:20001", nativev1.Connection{Protocol: "hysteria2", Security: "tls",
			ServerName: "a1.lbl.zone.test", Network: "udp"}), blockcheck.ClassPanelTLS, true, false},
		{bcEntry("de-1", "trojan", "trojan", "10.0.0.1:20002", nativev1.Connection{Protocol: "trojan", Security: "tls",
			ServerName: "a1.lbl.zone.test"}), blockcheck.ClassPanelTLS, false, false},
		{bcEntry("de-1", "managed.trojan", "trojan", "10.0.0.1:8443", nativev1.Connection{Protocol: "trojan", Security: "tls",
			ServerName: "de.example.net"}), blockcheck.ClassNamedTLS, false, false},
		{bcEntry("de-1", "reality", "vless_reality", "10.0.0.1:443", nativev1.Connection{Protocol: "vless", Security: "reality",
			ServerName: "www.example.com"}), blockcheck.ClassDonorTLS, false, false},
		{bcEntry("de-1", "ss", "ss_shadowtls", "10.0.0.1:8444", nativev1.Connection{Protocol: "shadowsocks",
			ShadowTLS: &nativev1.ShadowTLS{Version: 3, ServerName: "www.example.org"}}), blockcheck.ClassDonorTLS, false, false},
		{bcEntry("de-1", "awg", "amneziawg", "10.0.0.1:51822", nativev1.Connection{Protocol: "amneziawg", Network: "udp"}),
			blockcheck.ClassPlain, false, true},
		{bcEntry("de-1", "ss2", "shadowsocks", "10.0.0.1:8388", nativev1.Connection{Protocol: "shadowsocks"}), blockcheck.ClassPlain, false, false},
	}
	for _, c := range cases {
		tg := targetOf(c.e)
		if tg.Class != c.class || tg.QUIC != c.quic || tg.UDP != c.udp {
			t.Fatalf("%s: %+v", c.e.Key, tg)
		}
	}
}

// Входы, которых касается вывод: по ним «Авто» откладывает варианты (docs/07, «Проверки блокировок»).
func TestBlockAffected(t *testing.T) {
	es := []*entry{
		bcEntry("de-1", "trojan", "trojan", "10.0.0.1:20002", nativev1.Connection{Protocol: "trojan", Security: "tls", ServerName: "a1.lbl1.zone-a.test"}),
		bcEntry("de-1", "xhttp", "vless_xhttp", "10.0.0.1:20003", nativev1.Connection{Protocol: "vless", Security: "tls", ServerName: "a1.lbl1.zone-a.test"}),
		bcEntry("de-1", "trojan-2", "trojan", "10.0.0.1:20004", nativev1.Connection{Protocol: "trojan", Security: "tls", ServerName: "b2.lbl9.zone-b.test"}),
		bcEntry("de-1", "hysteria2", "hysteria2", "10.0.0.1:20001", nativev1.Connection{Protocol: "hysteria2", Security: "tls", ServerName: "a1.lbl1.zone-a.test"}),
		bcEntry("fi-1", "trojan", "trojan", "10.0.0.2:20002", nativev1.Connection{Protocol: "trojan", Security: "tls", ServerName: "c3.lbl2.zone-a.test"}),
		bcEntry("fi-1", "reality", "vless_reality", "10.0.0.2:443", nativev1.Connection{Protocol: "vless", Security: "reality", ServerName: "www.example.com"}),
	}
	var all []blockTarget
	for _, e := range es {
		all = append(all, blockTarget{Target: targetOf(e), key: e.Key, node: e.Node, profile: e.Profile})
	}
	me := all[0]
	if z := otherZone(me, all); z != "lbl9.zone-b.test" {
		t.Fatalf("other zone %q", z)
	}
	if z := otherZone(all[4], all); z != "" {
		t.Fatalf("fi-1 has one zone, got %q", z)
	}
	cases := map[string][]string{
		blockcheck.VerdictIPPort:       {"de-1/trojan", "de-1/xhttp", "de-1/trojan-2"},
		blockcheck.VerdictThrottling:   {"de-1/trojan", "de-1/xhttp", "de-1/trojan-2"},
		blockcheck.VerdictOneName:      {"de-1/trojan", "de-1/xhttp", "de-1/hysteria2"},
		blockcheck.VerdictNodeLabel:    {"de-1/trojan", "de-1/xhttp", "de-1/hysteria2"},
		blockcheck.VerdictSNIZone:      {"de-1/trojan", "de-1/xhttp", "de-1/hysteria2", "fi-1/trojan"},
		blockcheck.VerdictUndetermined: {"de-1/trojan"},
		// DPI узнаёт протокол, а не адрес: откладывается тот же профиль на всех нодах.
		blockcheck.VerdictProtocolReset: {"de-1/trojan", "de-1/trojan-2", "fi-1/trojan"},
	}
	for v, want := range cases {
		if got := affected(v, me, all); !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", v, got, want)
		}
	}
}

type bcPlatform struct {
	protected atomic.Int64
	mu        sync.Mutex
	logs      []string
}

func (p *bcPlatform) Protect(uintptr) bool { p.protected.Add(1); return true }

func (p *bcPlatform) Log(_, m string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logs = append(p.logs, m)
}

func (p *bcPlatform) Resolve(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
}

// Через Tunnel: сокеты проверок защищены, проверка 6 без sing-box — пропуск, DNS имени входа сверяется с адресом
// запуска, строка журнала — без адресов и имён.
func TestTunnelBlockCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // стенд теста
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close() //nolint:errcheck // стенд теста: закрытие сразу после ClientHello
		}
	}()
	p := &bcPlatform{}
	e := bcEntry("de-1", "ss", "shadowsocks", ln.Addr().String(), nativev1.Connection{Protocol: "shadowsocks", Host: "de.example.net"})
	tn := &Tunnel{p: p, entries: []*entry{e}}
	o := blockcheck.Options{TimeoutMillis: 500, NeutralAddress: "127.0.0.1:9", NeutralName: "neutral.test",
		TransferURL: "https://transfer.test/", TransferBytes: 4096, StallMillis: 100, TransferTimeoutMillis: 500}
	r, err := tn.BlockCheck(context.Background(), "de-1/ss", o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Class != blockcheck.ClassPlain || r.Checks[0].Result != blockcheck.ResultOK || r.Checks[5].Detail != "no_transfer" ||
		r.Verdict != blockcheck.VerdictUndetermined || r.DNS != DNSChanged || !slices.Equal(r.Affected, []string{"de-1/ss"}) {
		t.Fatalf("result %+v", r)
	}
	if p.protected.Load() == 0 {
		t.Fatal("block check sockets are not protected")
	}
	line := strings.Join(p.logs, "\n")
	if !strings.Contains(line, "block check de-1/ss") || strings.Contains(line, "127.0.0.1") || strings.Contains(line, "example") {
		t.Fatalf("log %q", line)
	}
}

func TestBlockCheckUnknownEndpoint(t *testing.T) {
	tn := &Tunnel{p: &bcPlatform{}}
	_, err := tn.BlockCheck(context.Background(), "x/y", blockcheck.Options{})
	if coreerr.Code(err) != coreerr.EndpointNotFound {
		t.Fatalf("err %v", err)
	}
}
