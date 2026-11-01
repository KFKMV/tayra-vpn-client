//go:build windows

package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/winnet"
)

// Живой тест туннеля на Windows (CI windows.yml, раннер windows-2025 с правами администратора; docs/08, «Что проверяет
// CI»): настоящий sing-box создаёт адаптер Wintun (auto_route, strict_route: false), движки — те же серверы
// лаборатории, что в live_test.go (Xray-core, sing-box, amneziawg-go на 127.0.0.1). Через каждый профиль: замер, DNS
// через туннель (запрос на адрес DNS в сети TUN перехватывает sing-box и отвечает резолвером «за нодой»), 1 МБ вниз и
// 256 КБ вверх обычным HTTP-клиентом системы, трафик которого Windows ведёт в TUN своим маршрутом; смена входов без
// закрытия TUN.
//
// Чтобы не отрезать раннеру сеть, туннель забирает только тестовые сети (route_address 198.18.0.0/15 и 2001:db8::/32,
// windowsRouteAddress), DNS адаптера выключен (dns_mode disabled, windowsDNSMode), kill switch WFP не ставится.
// Сокеты движков привязываются IP_UNICAST_IF (winnet.BindSocket) к loopback — к нему ведут адреса серверов; то, что
// привязка к физическому интерфейсу выводит сокет мимо TUN, этот тест не доказывает (маршрут 127.0.0.0/8 и так мимо
// TUN): это — живой тест в netns на Linux (метка protect) и проверка на машине (docs/08, чек-лист).
//
// Только с TAYRA_WINDOWS_LIVE=1: тест создаёт сетевой адаптер на этой машине.
func TestLiveWindows(t *testing.T) {
	if os.Getenv("TAYRA_WINDOWS_LIVE") != "1" {
		t.Skip("TAYRA_WINDOWS_LIVE is not 1: the test creates a wintun adapter and routes on this machine")
	}
	windowsRouteAddress = []string{"198.18.0.0/15", "2001:db8::/32"}
	windowsDNSMode = "disabled"
	t.Cleanup(func() { windowsRouteAddress, windowsDNSMode = nil, "" })

	k := newKeys(t)
	startWindowsLab(t, k)
	cfg := labFeed(k)
	// Hysteria2 со сменой портов в лаборатории Linux перенаправляет nftables; на Windows перенаправления нет — вход
	// убирается из ленты (смена портов проверяется в netns).
	for i, n := range cfg.Nodes {
		cfg.Nodes[i].Endpoints = slices.DeleteFunc(slices.Clone(n.Endpoints), func(e nativev1.Endpoint) bool {
			return e.Endpoint.ID == "hysteria2-salamander"
		})
	}
	feed, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lo := loopbackInterface(t)
	p := &winLabPlatform{}
	p.prot = winnet.NewFixedProtector(lo, p)
	opts := Options{DNS: "udp://" + labDNS + ":53", WGPrivateKey: k.awgClientPriv, CacheDir: t.TempDir(), LogLevel: "warn"}
	order := []string{"lab-1/vless-reality", "lab-1/vless-xhttp", "lab-1/trojan-ws", "lab-1/trojan-raw", "lab-1/trojan-grpc",
		"lab-1/trojan-httpupgrade", "lab-1/hysteria2", "lab-2/shadowtls", "lab-2/tuic", "lab-2/anytls", "lab-2/amneziawg",
		"lab-1/vless-reality"}
	if only := os.Getenv("TAYRA_LIVE_ONLY"); only != "" {
		order = strings.Split(only, ",")
	}
	var tn *Tunnel
	defer func() {
		if tn != nil {
			if err := tn.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, l := range p.logs {
			for _, secret := range []string{labHost, "127.0.0.1", k.uuid, k.realPub, k.ssServer, k.ssUser, k.stlsPassword, k.awgServerPub} {
				if strings.Contains(l, secret) {
					t.Errorf("journal line leaks a server parameter: %q", l)
				}
			}
			t.Log("journal: " + l)
		}
	}()
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	var report []string
	for i, key := range order {
		before := p.prot.Count()
		if i == 0 {
			opts.Endpoint = key
			tn, err = Start(context.Background(), 0, feed, opts, p)
			if err != nil {
				t.Fatalf("start %s: %v", key, err)
			}
			ifc, err := net.InterfaceByName(TunInterfaceName)
			if err != nil {
				t.Fatalf("wintun adapter %s: %v", TunInterfaceName, err)
			}
			t.Logf("wintun adapter %s, index %d, mtu %d", ifc.Name, ifc.Index, ifc.MTU)
		} else if err := tn.Select(key); err != nil {
			t.Fatalf("select %s: %v", key, err)
		}
		pr, err := tn.Probe(context.Background(), key, "http://"+labTarget+"/generate_204", 15*time.Second)
		if err != nil || pr.Status != http.StatusNoContent {
			t.Errorf("%s: probe %+v: %v", key, pr, err)
			continue
		}
		addrs, err := resolveViaTunnel(context.Background())
		if err != nil || !slices.Equal(addrs, []string{labTarget}) {
			t.Errorf("%s: DNS through the tunnel: %v %v", key, addrs, err)
			continue
		}
		start := time.Now()
		n, err := download(client, 1<<20)
		if err != nil {
			t.Errorf("%s: download: %v", key, err)
			continue
		}
		down := time.Since(start)
		body := make([]byte, 256<<10)
		for j := range body {
			body[j] = byte(j % 251)
		}
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/up", labTarget), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		// Тело — после «100 Continue» (как после рукопожатия TLS): первая запись больше 8 КБ у Trojan-клиента Xray
		// проверяется на Linux (docs/02, «Известные ошибки движков»).
		req.Header.Set("Expect", "100-continue")
		resp, err := (&http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			ExpectContinueTimeout: 10 * time.Second}}).Do(req)
		if err != nil {
			t.Errorf("%s: upload: %v", key, err)
			continue
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != strconv.Itoa(len(body)) {
			t.Errorf("%s: upload answer %q %v", key, got, err)
			continue
		}
		if p.prot.Count() == before && i == 0 {
			t.Errorf("%s: no engine socket went through the protector", key)
		}
		report = append(report, fmt.Sprintf("%s: probe %d ms, dns ok, %d bytes down in %v, %d bytes up", key, pr.Millis, n,
			down.Round(time.Millisecond), len(body)))
	}
	for _, r := range report {
		t.Log(r)
	}
	t.Logf("engine sockets bound by IP_UNICAST_IF: %d", p.prot.Count())
}

func download(c *http.Client, n int) (int, error) {
	resp, err := c.Get(fmt.Sprintf("http://%s/down?n=%d", labTarget, n))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	got := 0
	br := bufio.NewReader(resp.Body)
	for {
		b, err := br.ReadByte()
		if err != nil {
			break
		}
		if b != byte(got%251) {
			return got, fmt.Errorf("download corrupted at %d", got)
		}
		got++
	}
	if got != n {
		return got, fmt.Errorf("downloaded %d of %d bytes", got, n)
	}
	return got, nil
}

func loopbackInterface(t *testing.T) winnet.Interface {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			return winnet.Interface{Name: i.Name, Index: i.Index}
		}
	}
	t.Fatal("no loopback interface")
	return winnet.Interface{}
}

// winLabPlatform — служба Windows в тесте: protect — IP_UNICAST_IF на loopback, DNS имён нод — лаборатория, журнал.
type winLabPlatform struct {
	prot *winnet.Protector
	mu   sync.Mutex
	logs []string
}

func (p *winLabPlatform) Protect(fd uintptr) bool { return p.prot.Protect(fd) }

func (p *winLabPlatform) Log(level, message string) {
	p.mu.Lock()
	p.logs = append(p.logs, level+" "+message)
	p.mu.Unlock()
}

func (p *winLabPlatform) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	if host != labHost {
		return nil, fmt.Errorf("unknown host")
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// startWindowsLab — серверы лаборатории без того, что требует netns и nftables (цели «мимо VPN» на lo, смена портов).
func startWindowsLab(t *testing.T, k labKeys) { startLabCore(t, k) }
