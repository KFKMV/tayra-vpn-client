package xray

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// TestNewOutboundFromSamples создаёт экземпляр Xray для каждого входа образцов ленты, который берёт этот адаптер.
// Тест намеренно в пакете xray, без импортов других пакетов ядра: так он видит ровно те регистрации Xray, что
// попадают в AAR. Без импорта app/proxyman/inbound core.New падал «InboundConfig is not registered» на всех входах
// Xray (полевой отчёт 25.10.2026), а тесты tunnel этого не замечали — там импорт был в live_test.go.
func TestNewOutboundFromSamples(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "contract", "native-v1")
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no feed samples in %s: %v", dir, err)
	}
	var a Adapter
	tried := 0
	for _, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := nativev1.ParseStrict(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, n := range f.Config.Nodes {
			for _, e := range n.Endpoints {
				if a.Check(e) != nil {
					continue
				}
				tried++
				cfg := engine.OutboundConfig{Node: n, Endpoint: e, Protector: allow{}, Log: discard{},
					Server: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), uint16(e.Endpoint.Port))}
				o, err := a.NewOutbound(context.Background(), cfg)
				if err != nil {
					t.Errorf("%s %s/%s: %v", filepath.Base(name), n.Name, e.Profile, err)
					continue
				}
				if err := o.Close(); err != nil {
					t.Errorf("%s %s/%s: close: %v", filepath.Base(name), n.Name, e.Profile, err)
				}
			}
		}
	}
	if tried == 0 {
		t.Fatal("no Xray endpoints in the feed samples")
	}
	t.Logf("%d Xray endpoints started", tried)
}

type allow struct{}

func (allow) Protect(uintptr) bool { return true }

type discard struct{}

func (discard) Log(string, string) {}

// Hysteria2 с Salamander и сменой портов: finalmask с маской salamander и quicParams.udpHop (диапазон и интервал явно),
// экземпляр Xray с таким конфигом создаётся. Без полей ленты finalmask нет.
func TestHysteria2SalamanderHop(t *testing.T) {
	e := nativev1.Endpoint{Engine: nativev1.EngineXray, Profile: nativev1.ProfileHysteria2, Credential: "11111111-2222-3333-4444-555555555555",
		Endpoint: nativev1.Connection{ID: "hysteria2", Protocol: "hysteria2", Port: 25000, Host: "203.0.113.10", Network: "udp",
			Security: "tls", ServerName: "a.b.example.com",
			Obfs: &nativev1.Obfs{Type: nativev1.ObfsSalamander, Password: "0123456789abcdef"},
			Hop:  &nativev1.PortHop{From: 20000, To: 32767, Except: []int{20000, 21000, 21001, 32767}, Interval: 30}}}
	cfg := engine.OutboundConfig{Endpoint: e, Protector: allow{}, Log: discard{}, Server: netip.MustParseAddrPort("203.0.113.10:25000")}
	raw, err := ConfigJSON(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Исключения (порты других служб ноды) — не в списке: отрезки диапазона без них.
	want := `"finalmask":{"quicParams":{"udpHop":{"interval":30,"ports":"20001-20999,21002-32766"}},"udp":[{"settings":{"password":"0123456789abcdef"},"type":"salamander"}]}`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("config %s lacks %s", raw, want)
	}
	o, err := Adapter{}.NewOutbound(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	e.Endpoint.Obfs, e.Endpoint.Hop = nil, nil
	raw, err = ConfigJSON(engine.OutboundConfig{Endpoint: e, Server: cfg.Server})
	if err != nil || strings.Contains(string(raw), "finalmask") {
		t.Fatalf("plain hysteria2: %s, %v", raw, err)
	}
}
