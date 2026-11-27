//go:build linux

// Живой тест — только Linux: сетевое пространство имён, TUN по дескриптору и метка сокета (SO_MARK).

package tunnel

// Живой тест сайтов мимо VPN (ошибка 0.1.4: сайт списка «Мимо VPN» не открывался в Chrome). Окружение — то же, что у
// TestLiveProfiles (live_test.go), и ещё IPv6: TUN несёт IPv6 (маршрут по умолчанию ::/0 — в TUN, как у VpnService), а
// у «сети телефона» IPv6 нет — защищённые сокеты (метка protect) по IPv6 получают «network is unreachable», как на
// Wi-Fi без IPv6. Резолвер туннеля отвечает на имена сайтов и A (directHostIP), и AAAA (directHostIP6).
//
// Браузер открывает сайт по имени: DNS через TUN, затем соединение по первому адресу, IPv6 — первым (так Chrome на
// телефоне и шёл мимо VPN по IPv6: в журнале sing-box «open connection to [ip]:443 using outbound/direct[direct]: dial
// wlan0 (45): dial tcp [ip]:443: connect: network is unreachable»). Проверяются HTTP (sniff по Host), HTTPS (по SNI) и
// HTTP/3 (QUIC, по SNI в Initial), при final direct («Только выбранные сайты через VPN») и final vpn, на входе с IPv6
// (lab-1) и без (lab-2), и на AmneziaWG через мост (lab-2/amneziawg, полевой отчёт 0.1.7). При final direct — ещё и
// правило сетей vpn после сайтов (так сервер ведёт частные сети при выключенном «Доступе к локальной сети без VPN»):
// адрес из него уходит через VPN, а не напрямую по final.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"

	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

func TestLiveProfilesDirectSites(t *testing.T) {
	if os.Getenv("TAYRA_NETNS") != "1" {
		reexecInNetns(t)
		return
	}
	liveDirectSites(t)
}

// startDirectTLS — HTTPS и HTTP/3 на directHostIP: ответ "direct" (адрес и HTTP на нём — startLab).
func startDirectTLS(t *testing.T, cert tls.Certificate) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") })
	l, err := tls.Listen("tcp", net.JoinHostPort(directHostIP, strconv.Itoa(directTLSPort)),
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	serve(t, l, h)
	pc, err := net.ListenPacket("udp", net.JoinHostPort(directHostIP, strconv.Itoa(directQUICPort)))
	if err != nil {
		t.Fatal(err)
	}
	s := &http3.Server{Handler: h, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	go s.Serve(pc) //nolint:errcheck // Serve кончается закрытием в t.Cleanup
	t.Cleanup(func() { s.Close(); pc.Close() })
}

// setupNetns6 — IPv6 приложений идёт в TUN, а защищённые сокеты движков по IPv6 — «network is unreachable».
func setupNetns6(t *testing.T) {
	run(t, "ip", "-6", "addr", "add", TunInet6.String(), "dev", "tayra0", "nodad")
	run(t, "ip", "-6", "route", "add", "default", "dev", "tayra0")
	run(t, "ip", "-6", "rule", "add", "pref", "10", "fwmark", strconv.Itoa(labMark), "unreachable")
}

// tunResolver — DNS, который служба отдаёт системе (адрес в TUN), как у приложений телефона.
var tunResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "udp", net.JoinHostPort(TunDNS.String(), "53"))
}}

// kernel6 — у ядра есть IPv6 (/proc/net/if_inet6); без него браузер теста IPv6-адреса не пробует.
var kernel6 bool

// browserAddrs — адреса имени через DNS туннеля, IPv6 первым (ядро без IPv6 — только IPv4).
func browserAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := tunResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if !kernel6 {
		addrs = slices.DeleteFunc(addrs, netip.Addr.Is6)
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%s: no IPv4 address and the kernel has no IPv6", host)
		}
	}
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		if a.Is6() == b.Is6() {
			return 0
		}
		if a.Is6() {
			return -1
		}
		return 1
	})
	return addrs, nil
}

// aaaa — есть ли у имени AAAA в DNS туннеля.
func aaaa(ctx context.Context, host string) (bool, error) {
	addrs, err := tunResolver.LookupNetIP(ctx, "ip6", host)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return false, nil
	}
	return len(addrs) > 0, err
}

// browserDial — как Happy Eyeballs браузера: адреса по очереди (IPv6 первым), следующий — только если TCP к прежнему
// не установился. Установился — дальше браузер с ним и остаётся, даже если затем сброс: так ошибка отчёта и выглядела
// (sing-box решал маршрут после рукопожатия). Шлюз IPv6 отказывает по SYN — браузер сразу переходит на IPv4.
func browserDial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	addrs, err := browserAddrs(ctx, host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	var errs []error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func fetch(c *http.Client, url string) (string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck // тело читается ниже
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func liveDirectSites(t *testing.T) {
	fd := setupNetns(t)
	// Ядро без IPv6 (ipv6.disable=1): IPv6 приложений в TUN не направить — проверяются DNS (AAAA только у имён через VPN)
	// и прямой путь по IPv4, без попытки по IPv6. В CI (TAYRA_LIVE_REQUIRED) IPv6 обязателен: пропуск был бы тихим.
	_, err := os.Stat("/proc/net/if_inet6")
	kernel6 = err == nil
	switch {
	case kernel6:
		setupNetns6(t)
	case os.Getenv("TAYRA_LIVE_REQUIRED") == "1":
		t.Fatal("kernel has no IPv6 (/proc/net/if_inet6): the IPv6 part of the direct sites test cannot run")
	default:
		t.Log("kernel has no IPv6 (/proc/net/if_inet6): IPv6 into the TUN is not checked, DNS and direct over IPv4 are")
	}
	k := newKeys(t)
	startLab(t, k)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(k.certPEM))
	tlsConf := &tls.Config{RootCAs: roots}
	web := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DialContext: browserDial,
		TLSClientConfig: tlsConf, DisableKeepAlives: true}}
	h3 := func(url string) (string, error) {
		tr := &http3.Transport{TLSClientConfig: tlsConf, Dial: func(ctx context.Context, addr string, tc *tls.Config,
			qc *quic.Config) (*quic.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			addrs, err := browserAddrs(ctx, host)
			if err != nil {
				return nil, err
			}
			tc = tc.Clone()
			tc.ServerName = host
			return quic.DialAddr(ctx, net.JoinHostPort(addrs[0].String(), port), tc, qc)
		}}
		defer tr.Close() //nolint:errcheck // соединение одного запроса
		return fetch(&http.Client{Timeout: 15 * time.Second, Transport: tr}, url)
	}
	p := &labPlatform{}
	opts := Options{DNS: "udp://" + labDNS + ":53", WGPrivateKey: k.awgClientPriv, CacheDir: t.TempDir(),
		LogLevel: cmpOr(os.Getenv("TAYRA_LIVE_LOG"), "warn"), Network: NetworkOptions{Name: "lo", Index: 1, Type: "other"}, OwnPackage: "com.tayravpn.app"}
	var report []string
	for _, c := range []struct {
		endpoint, final string
		ipv6            bool
	}{
		{"lab-1/vless-reality", "direct", true}, {"lab-1/vless-reality", "vpn", true},
		{"lab-2/anytls", "direct", false}, {"lab-2/anytls", "vpn", false},
		// AmneziaWG через мост (полевой отчёт 0.1.7: вход ca1-1/amneziawg): правила ленты — те же, TUN у sing-box.
		{"lab-2/amneziawg", "direct", false},
	} {
		name := fmt.Sprintf("%s final=%s", c.endpoint, c.final)
		cfg := labFeed(k)
		r := nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "all", List: []string{}}, TunExclude: []string{},
			Rules: []nativev1.RouteRule{{Outbound: "direct", DomainSuffix: []string{directHost}}}, Final: c.final}
		if c.final == "direct" {
			// Как собирает сервер для «Только выбранные сайты через VPN» и «Сайты мимо VPN» (VPN-system
			// internal/subscription/singbox.go, appSettings): сайты обоих списков, затем final direct.
			r.Mode = "selected"
			r.Rules = append([]nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{vpnHost}}}, r.Rules...)
			// «Доступ к локальной сети без VPN» выключен (VPN-system docs/04, п. 5): частные сети — правилом сетей vpn
			// после сайтов, хотя final direct. directIP здесь — «адрес локальной сети»: напрямую он ответил бы "direct".
			r.Rules = append(r.Rules, nativev1.RouteRule{Outbound: "vpn", IPCIDR: []string{directIP + "/32"}})
		}
		cfg.Settings = &nativev1.AppSettings{Protocol: "auto", Routing: r}
		feed, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		opts.Endpoint = c.endpoint
		tn, err := Start(context.Background(), fd, feed, opts, p)
		if err != nil {
			t.Fatalf("%s: start: %v", name, err)
		}
		var fails []string
		check := func(what, got string, err error, want string) {
			if err != nil || got != want {
				fails = append(fails, fmt.Sprintf("%s: %q %v, want %q", what, got, err, want))
			}
		}
		if pr, err := tn.Probe(context.Background(), c.endpoint, "http://"+labTarget+"/generate_204", 15*time.Second); err != nil ||
			pr.Status != http.StatusNoContent {
			fails = append(fails, fmt.Sprintf("probe %+v: %v", pr, err))
		}
		if st := tn.Status(); st.IPv6 != c.ipv6 {
			t.Fatalf("%s: tunnel ipv6=%t, want %t", name, st.IPv6, c.ipv6)
		}
		// AAAA — только у имён через VPN и только в туннеле с IPv6.
		for host, want := range map[string]bool{directHost: false, vpnHost: c.ipv6 && c.final == "direct",
			otherHost: c.ipv6 && c.final == "vpn"} {
			if host == vpnHost && c.final == "vpn" {
				continue // правила vpn.lab в этой ленте нет: имя идёт по final, как other.lab
			}
			got, err := aaaa(context.Background(), host)
			if err != nil || got != want {
				fails = append(fails, fmt.Sprintf("AAAA %s: %t %v, want %t", host, got, err, want))
			}
		}
		web6 := fmt.Sprintf("http://[%s]:%d/where", directHostIP6, directPort)
		for _, u := range []struct{ what, url, want string }{
			{"HTTP " + directHost, fmt.Sprintf("http://%s:%d/where", directHost, directPort), "direct"},
			{"HTTPS " + directHost, fmt.Sprintf("https://%s:%d/where", directHost, directTLSPort), "direct"},
			{"HTTP/3 " + directHost, fmt.Sprintf("https://%s:%d/where", directHost, directQUICPort), "direct"},
			{"HTTP " + otherHost, fmt.Sprintf("http://%s:%d/where", otherHost, directPort), map[string]string{"direct": "direct", "vpn": "vpn"}[c.final]},
		} {
			var got string
			var err error
			if strings.HasPrefix(u.what, "HTTP/3") {
				got, err = h3(u.url)
			} else {
				got, err = fetch(web, u.url)
			}
			check(u.what, got, err, u.want)
		}
		if c.final == "direct" {
			got, err := fetch(web, fmt.Sprintf("http://%s:%d/where", vpnHost, directPort))
			check("HTTP "+vpnHost, got, err, "vpn")
			got, err = fetch(web, fmt.Sprintf("https://%s:%d/where", otherHost, directTLSPort))
			check("HTTPS "+otherHost, got, err, "direct")
			// Адрес без имени — обычным клиентом: соединение идёт в TUN маршрутом ядра, как у приложения телефона.
			got, err = fetch(&http.Client{Timeout: 15 * time.Second}, fmt.Sprintf("http://%s:%d/where", directIP, directPort))
			check("HTTP "+directIP+" (network rule vpn)", got, err, "vpn")
		}
		// IPv6 мимо VPN не доходит (у сети под туннелем его нет). Раньше приложение получало сброс уже открытого
		// соединения (ошибка телефона 0.1.4 и Windows 0.9.3+25); шлюз IPv6 отказывает по SYN: TCP не устанавливается вовсе
		// (ECONNREFUSED сразу), и браузер переходит на IPv4 (browserDial, проверки выше).
		if c.ipv6 && kernel6 {
			var d net.Dialer
			start := time.Now()
			conn, err := d.Dial("tcp", net.JoinHostPort(directHostIP6, strconv.Itoa(directPort)))
			took := time.Since(start)
			switch {
			case err == nil:
				got, ferr := fetch(web, web6)
				conn.Close() //nolint:errcheck // соединение проверки
				fails = append(fails, fmt.Sprintf("IPv6 literal direct: tcp established (then %q %v): not refused at setup", got, ferr))
			case !errors.Is(err, syscall.ECONNREFUSED) || took > time.Second:
				fails = append(fails, fmt.Sprintf("IPv6 literal direct: %v in %v, want connection refused at once", err, took))
			default:
				report = append(report, fmt.Sprintf("%s: IPv6 literal direct refused at setup in %v", name, took))
			}
		}
		if err := tn.Close(); err != nil {
			t.Errorf("%s: close: %v", name, err)
		}
		if len(fails) > 0 {
			t.Errorf("%s:\n  %s", name, strings.Join(fails, "\n  "))
		} else {
			report = append(report, name+": direct by name ok over HTTP, HTTPS and HTTP/3; AAAA only for names via VPN")
		}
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
