//go:build linux

// Живой тест — только Linux: сетевое пространство имён, TUN по дескриптору и метка сокета (SO_MARK).

package tunnel

// Живой тест туннеля (Ф0-3): в отдельном сетевом пространстве имён (unshare) — TUN, как его даёт
// VpnService.Builder.establish(), настоящий sing-box с TUN, и серверы тех же модулей, что у клиента (Xray-core,
// sing-box, amneziawg-go), на 127.0.0.1. Через каждый профиль — замер (Probe), 10 МБ вниз и 1 МБ вверх обычным
// HTTP-клиентом системы, трафик которого идёт в TUN маршрутом ядра, и первая запись 64 КБ одним вызовом сразу после
// подключения (ошибка Trojan-клиента Xray 26.3.27, docs/02-engines.md, «Известные ошибки движков»).
//
// protect() проверяется по-настоящему: правило маршрутизации пускает к портам серверов только сокеты с меткой
// 0x7a, а метку ставит тестовый Protector (на Android protect делает то же через свой fwmark). Сокет движка без
// protect ушёл бы в TUN по кругу, и передача не прошла бы.
//
// Порты на loopback: после всех передач список слушающих TCP-сокетов тот же, что до запуска туннеля (одни тестовые
// серверы) — у клиента нет локального SOCKS/HTTP-входа (риск Р4).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
)

func TestLiveProfiles(t *testing.T) {
	if os.Getenv("TAYRA_NETNS") != "1" {
		reexecInNetns(t)
		return
	}
	liveProfiles(t)
}

// reexecInNetns — тот же тест (t.Name()) в новом сетевом пространстве имён: unshare -rn (пользовательское), иначе sudo -n
// unshare -n (раннер CI). Ни то, ни другое недоступно — тест пропускается с причиной (это видно в выводе go test -v).
func reexecInNetns(t *testing.T) {
	if testing.Short() {
		t.Skip("live tunnel test is skipped in -short mode")
	}
	if !(singbox.Adapter{}).Info().Built {
		// Без тегов sing-box собран без gVisor, QUIC и uTLS: входы sing-box (TUIC, AnyTLS, ShadowTLS, Trojan) дали бы
		// engine_not_built посреди теста — причина видна сразу.
		t.Fatalf("live tunnel test needs the core build tags: go test -tags %s -ldflags=-checklinkname=0 (as in CI)", singbox.BuildTags)
	}
	var prefix []string
	for _, p := range [][]string{{"unshare", "-rn"}, {"sudo", "-n", "unshare", "-n"}} {
		if err := exec.Command(p[0], append(p[1:], "true")...).Run(); err == nil {
			prefix = p
			break
		}
	}
	if prefix == nil {
		const why = "live tunnel test needs a network namespace: neither 'unshare -rn' nor 'sudo -n unshare -n' works here"
		if os.Getenv("TAYRA_LIVE_REQUIRED") == "1" {
			t.Fatal(why) // CI: тест обязателен, пропуск был бы тихим
		}
		t.Skip(why)
	}
	args := append(prefix[1:], "env", "TAYRA_NETNS=1", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=8m")
	cmd := exec.Command(prefix[0], args...)
	out, err := cmd.CombinedOutput()
	t.Logf("netns run (%s):\n%s", strings.Join(prefix, " "), out)
	if err != nil {
		t.Fatalf("live tunnel test in netns failed: %v", err)
	}
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// openTun — TUN так же, как его отдаёт Android: открытый дескриптор готового интерфейса.
func openTun(t *testing.T) int {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/net/tun: %v", err)
	}
	ifr, err := unix.NewIfreq("tayra0")
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("TUNSETIFF: %v", err)
	}
	return fd
}

func setupNetns(t *testing.T) int {
	run(t, "ip", "link", "set", "lo", "up")
	fd := openTun(t)
	run(t, "ip", "addr", "add", TunInet4.String(), "dev", "tayra0")
	run(t, "ip", "link", "set", "tayra0", "up")
	// Таблица 100 — «всё в TUN», как маршруты VpnService. В локальную таблицу — только: сокеты с меткой protect,
	// ответы тестовых серверов (их порты источника), соединения серверов с целью, DNS и донором TLS, пакеты из TUN.
	run(t, "ip", "route", "add", "default", "dev", "tayra0", "table", "100")
	// Маршрут по умолчанию в main — только для sing-box тестового сервера (он ищет сеть по netlink; правило pref 100
	// ниже всё равно ведёт трафик в таблицу 100).
	run(t, "ip", "route", "add", "default", "dev", "lo")
	run(t, "ip", "rule", "add", "pref", "10", "fwmark", strconv.Itoa(labMark), "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "11", "sport", "20000-20099", "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "12", "dport", fmt.Sprintf("%d-%d", dnsPort, donorPort), "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "13", "iif", "tayra0", "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "100", "lookup", "100")
	run(t, "ip", "rule", "del", "pref", "0")
	run(t, "ip", "rule", "add", "pref", "1000", "lookup", "local")
	return fd
}

// labPlatform — служба Android в тесте: protect ставит метку, DNS сети отвечает 127.0.0.1, журнал собирается.
type labPlatform struct {
	protects atomic.Int64
	mu       sync.Mutex
	logs     []string
}

func (p *labPlatform) Protect(fd uintptr) bool {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, labMark); err != nil {
		return false
	}
	p.protects.Add(1)
	return true
}

func (p *labPlatform) Log(level, message string) {
	p.mu.Lock()
	p.logs = append(p.logs, level+" "+message)
	p.mu.Unlock()
}

func (p *labPlatform) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	if host != labHost {
		return nil, fmt.Errorf("unknown host")
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// listeningTCP — слушающие TCP-сокеты пространства имён (/proc/net/tcp, tcp6: состояние 0A).
func listeningTCP(t *testing.T) []string {
	var out []string
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if os.IsNotExist(err) && f == "/proc/net/tcp6" {
			continue // IPv6 в этом ядре выключен
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) > 3 && fields[3] == "0A" {
				out = append(out, fields[1])
			}
		}
	}
	slices.Sort(out)
	return out
}

// startLab — серверы пространства имён: общая лаборатория (startLabCore: цель HTTP за нодами, донор TLS, резолвер
// туннеля, серверы нод) и то, что требует netns: цели «мимо VPN» (HTTP на directIP и directHostIP, HTTPS и HTTP/3 на
// directHostIP) и перенаправление диапазона смены портов Hysteria2 (nftables).
func startLab(t *testing.T, k labKeys) {
	cert, err := tls.X509KeyPair([]byte(k.certPEM), []byte(k.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	// Цель «мимо VPN»: адреса на lo, ответ "direct". Пакет клиента к ним всё равно идёт в TUN (таблица 100), и только
	// правило маршрута sing-box выводит его наружу через direct (сокет с protect).
	run(t, "ip", "addr", "add", directIP+"/32", "dev", "lo")
	run(t, "ip", "addr", "add", directHostIP+"/32", "dev", "lo")
	for _, ip := range []string{directIP, directHostIP} {
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(directPort)))
		if err != nil {
			t.Fatal(err)
		}
		serve(t, l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }))
	}
	startDirectTLS(t, cert)
	labHopNFT(t)
	startLabCore(t, k)
}

// labHopNFT — перенаправление диапазона смены портов на вход hysteria2_salamander и набор портов, на которые шли пакеты.
func labHopNFT(t *testing.T) {
	except := make([]string, len(labHopExcept))
	for i, p := range labHopExcept {
		except[i] = strconv.Itoa(p)
	}
	script := fmt.Sprintf(`table inet lab_hop {
  set hy2_seen { type inet_service; flags dynamic; }
  set hop_except { type inet_service; elements = { %s }; }
  chain output {
    type nat hook output priority dstnat; policy accept;
    udp dport %d-%d add @hy2_seen { udp dport }
    udp dport @hop_except accept
    udp dport %d-%d redirect to :%d
  }
}
`, strings.Join(except, ", "), labHopFrom, labHopTo, labHopFrom, labHopTo, labPorts["hysteria2_salamander"])
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft (hysteria2 port hopping in the lab): %v: %s", err, out)
	}
}

// hopPortsSeen — порты диапазона смены портов, на которые шли пакеты клиента.
func hopPortsSeen(t *testing.T) []int {
	out, err := exec.Command("nft", "-j", "list", "set", "inet", "lab_hop", "hy2_seen").Output()
	if err != nil {
		t.Fatalf("nft list set: %v", err)
	}
	var parsed struct {
		Nftables []struct {
			Set *struct {
				Elem []int `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("nft -j: %v: %s", err, out)
	}
	for _, item := range parsed.Nftables {
		if item.Set != nil {
			slices.Sort(item.Set.Elem)
			return item.Set.Elem
		}
	}
	return nil
}

func liveProfiles(t *testing.T) {
	fd := setupNetns(t)
	k := newKeys(t)
	startLab(t, k)
	before := listeningTCP(t)

	cfg := labFeed(k)
	feed, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &labPlatform{}
	// Резолвер туннеля — UDP-сервер «за нодой» (в жизни — DoH 1.1.1.1, решение Д8): до него клиент может дойти только
	// через вход.
	opts := Options{DNS: "udp://" + labDNS + ":53", WGPrivateKey: k.awgClientPriv, CacheDir: t.TempDir(), LogLevel: cmpOr(os.Getenv("TAYRA_LIVE_LOG"), "warn"),
		Network: NetworkOptions{Name: "lo", Index: 1, Type: "other"}, OwnPackage: "com.tayravpn.app"}
	order := []string{"lab-1/vless-reality", "lab-1/vless-xhttp", "lab-1/trojan-ws", "lab-1/trojan-raw", "lab-1/trojan-grpc",
		"lab-1/trojan-httpupgrade", "lab-1/trojan-xhttp", "lab-1/hysteria2", "lab-1/hysteria2-salamander", "lab-2/shadowtls", "lab-2/tuic", "lab-2/anytls",
		"lab-2/amneziawg", "lab-1/vless-reality"}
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
			for _, secret := range []string{labHost, "127.0.0.1", k.uuid, k.realPub, k.ssServer, k.ssUser, k.stlsPassword, k.awgServerPub, labSalamander} {
				if strings.Contains(l, secret) {
					t.Errorf("journal line leaks a server parameter: %q", l)
				}
			}
			t.Log("journal: " + l)
		}
	}()
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	expectClient := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		ExpectContinueTimeout: 10 * time.Second}}
	if only := os.Getenv("TAYRA_LIVE_ONLY"); only != "" {
		order = strings.Split(only, ",")
	}
	var report []string
	for i, key := range order {
		protects := p.protects.Load()
		if i == 0 {
			opts.Endpoint = key
			// Контекст запуска отменяется сразу после него — как у службы Windows (контекст операции подключения
			// service.Machine): туннель живёт до Close, а не до конца контекста запуска (singbox.Start).
			sctx, scancel := context.WithCancel(context.Background())
			tn, err = Start(sctx, fd, feed, opts, p)
			scancel()
			if err != nil {
				t.Fatalf("start %s: %v", key, err)
			}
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
		if err := checkDirect(client); err != nil {
			t.Errorf("%s: routing rules: %v", key, err)
			continue
		}
		start := time.Now()
		resp, err := client.Get(fmt.Sprintf("http://%s/down?n=%d", labTarget, downBytes))
		if err != nil {
			t.Errorf("%s: download: %v", key, err)
			continue
		}
		n := 0
		br := bufio.NewReader(resp.Body)
		for {
			c, err := br.ReadByte()
			if err != nil {
				break
			}
			if c != byte(n%251) {
				t.Errorf("%s: download corrupted at %d", key, n)
				break
			}
			n++
		}
		resp.Body.Close()
		down := time.Since(start)
		if n != downBytes {
			t.Errorf("%s: downloaded %d of %d bytes", key, n, downBytes)
			continue
		}
		body := make([]byte, upBytes)
		for j := range body {
			body[j] = byte(j % 251)
		}
		start = time.Now()
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/up", labTarget), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		xrayTrojan := key == "lab-1/trojan-xhttp"
		if xrayTrojan {
			// Известная ошибка Xray-core 26.3.27 (та же версия на нодах): выход Trojan рвёт соединение, если первая
			// порция данных больше ~8 КБ (proxy/trojan ConnWriter → BufferedWriter.Write → ErrBufferFull). Trojan по
			// XHTTP остаётся у Xray (в sing-box XHTTP нет); здесь тело идёт после «100 Continue», как после рукопожатия
			// TLS. Остальные транспорты Trojan — у sing-box, ему это не нужно. docs/02-engines.md, «Известные ошибки».
			req.Header.Set("Expect", "100-continue")
		}
		resp, err = expectClient.Do(req)
		if err != nil {
			t.Errorf("%s: upload: %v", key, err)
			continue
		}
		got, _ := io.ReadAll(resp.Body) //nolint:errcheck // пустой ответ — ошибка ниже
		resp.Body.Close()
		if string(got) != strconv.Itoa(upBytes) {
			t.Errorf("%s: upload answer %q", key, got)
			continue
		}
		up := time.Since(start)
		// Первая запись 64 КБ сразу после подключения. Trojan-клиент Xray 26.3.27 её обрывает (тест ждёт обрыва, пока
		// версия та же: исправление в Xray v26.9.9 — повод вернуть Trojan по XHTTP в проверку и обновить docs/02);
		// sing-box и остальные профили её передают.
		err = firstWrite(firstWriteBytes)
		first := "64 KiB first write ok"
		switch {
		case xrayTrojan && err == nil:
			t.Errorf("%s: first write of %d bytes passed through the Xray %s Trojan client: XTLS/Xray-core#5287 is not "+
				"reproduced, update docs/02-engines.md and singbox.TrojanTakeover", key, firstWriteBytes, engine.XrayVersion)
		case xrayTrojan:
			first = "64 KiB first write breaks as known (Xray Trojan client, XTLS/Xray-core#5287)"
			t.Logf("%s: first write of %d bytes through the Xray Trojan client: %v", key, firstWriteBytes, err)
		case err != nil:
			t.Errorf("%s: first write of %d bytes: %v", key, firstWriteBytes, err)
			continue
		}
		if p.protects.Load() == protects && i < len(order)-1 {
			t.Errorf("%s: no engine socket went through protect", key)
		}
		st := tn.Status()
		if st.Selected != key {
			t.Errorf("%s: status selected %s", key, st.Selected)
		}
		report = append(report, fmt.Sprintf("%s: probe %d ms (warm-up %d ms), DNS via tunnel ok, rules direct ok, 10 MiB down %.1f MiB/s, 1 MiB up %.1f MiB/s, %s, ipv6=%t, protect calls +%d",
			key, pr.Millis, pr.WarmupMillis, float64(downBytes)/(1<<20)/down.Seconds(), float64(upBytes)/(1<<20)/up.Seconds(), first, st.IPv6,
			p.protects.Load()-protects))
	}
	// Hysteria2 с Salamander и сменой портов: соединение переживает несколько смен порта (пакеты шли не меньше чем на
	// два порта диапазона), и после них данные идут.
	if os.Getenv("TAYRA_LIVE_ONLY") == "" || slices.Contains(order, "lab-1/hysteria2-salamander") {
		const key = "lab-1/hysteria2-salamander"
		if err := tn.Select(key); err != nil {
			t.Fatalf("select %s: %v", key, err)
		}
		// Порт меняется раз в labHopInterval, но клиент выбирает его случайно и может остаться на прежнем: окно —
		// не меньше трёх интервалов (смены переживаются), дальше — до второго порта, но не дольше шести интервалов.
		// Раньше окно было ровно три интервала, и тест изредка ловил клиента на одном порту (CI v0.1.17).
		start := time.Now()
		minEnd := start.Add(3*labHopInterval*time.Second + 2*time.Second)
		maxEnd := start.Add(6*labHopInterval*time.Second + 2*time.Second)
		for now := time.Now(); now.Before(maxEnd); now = time.Now() {
			if !now.Before(minEnd) && len(hopPortsSeen(t)) >= 2 {
				break
			}
			if err := firstWrite(firstWriteBytes); err != nil {
				t.Errorf("%s: transfer while hopping: %v", key, err)
				break
			}
			time.Sleep(time.Second)
		}
		seen := hopPortsSeen(t)
		hitExcept := slices.ContainsFunc(seen, func(p int) bool { return slices.Contains(labHopExcept, p) })
		switch {
		case len(seen) < 2:
			t.Errorf("%s: packets went to %v only: the client did not hop within %d-%d", key, seen, labHopFrom, labHopTo)
		case hitExcept:
			t.Errorf("%s: packets went to %v, some of them to the excepted ports %v", key, seen, labHopExcept)
		default:
			report = append(report, fmt.Sprintf("%s: salamander, transfers across hops ok, ports used %v (except %v untouched)", key, seen, labHopExcept))
		}
	}
	// Вход ShadowTLS без udp_over_tcp: TCP идёт, UDP через вход не передаётся — резолвер туннеля в тесте по UDP, и
	// sing-box отказывает ему сразу (ошибка в журнале sing-box; приложение ответа DNS не получает). В журнале службы —
	// строка о том, что нода UoT не объявила.
	if os.Getenv("TAYRA_LIVE_ONLY") == "" {
		const key = "lab-2/shadowtls-no-uot"
		if err := tn.Select(key); err != nil {
			t.Fatalf("select %s: %v", key, err)
		}
		pr, err := tn.Probe(context.Background(), key, "http://"+labTarget+"/generate_204", 15*time.Second)
		if err != nil || pr.Status != http.StatusNoContent {
			t.Errorf("%s: probe %+v: %v", key, pr, err)
		}
		if err := firstWrite(firstWriteBytes); err != nil {
			t.Errorf("%s: TCP: %v", key, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err := resolveViaTunnel(ctx)
		cancel()
		if err == nil {
			t.Errorf("%s: DNS over UDP went through an endpoint without udp_over_tcp: %v", key, addrs)
		} else {
			report = append(report, fmt.Sprintf("%s: probe %d ms, 64 KiB first write ok, DNS over UDP refused as declared (no udp_over_tcp): %v",
				key, pr.Millis, err))
		}
	}
	p.mu.Lock()
	journal := strings.Join(p.logs, "\n")
	p.mu.Unlock()
	for _, want := range []string{"lab-1/trojan-ws profile=trojan engine=xray runs on the sing-box adapter",
		"lab-2/shadowtls: UDP goes over TCP (udp_over_tcp 2 from the feed)", "lab-2/shadowtls-no-uot: udp_over_tcp is not declared"} {
		if !strings.Contains(journal, want) {
			t.Errorf("journal misses %q", want)
		}
	}
	if strings.Contains(journal, "lab-1/trojan-xhttp profile=trojan engine=xray runs on") {
		t.Error("trojan over xhttp must stay on xray")
	}
	for _, r := range report {
		t.Log(r)
	}
	if after := listeningTCP(t); !slices.Equal(before, after) {
		t.Errorf("tunnel opened listening TCP sockets: before %v, after %v", before, after)
	}
}

// checkDirect — правила ленты: сеть ip_cidr и сайт domain_suffix (имя — из sniff заголовка Host) идут мимо VPN.
// Через VPN тот же адрес не отвечал бы "direct": серверы нод ведут всё к цели HTTP.
func checkDirect(c *http.Client) error {
	for _, u := range []struct{ url, host string }{
		{fmt.Sprintf("http://%s:%d/", directIP, directPort), ""},
		{fmt.Sprintf("http://%s:%d/", directHostIP, directPort), directHost},
	} {
		req, err := http.NewRequest(http.MethodGet, u.url, nil)
		if err != nil {
			return err
		}
		if u.host != "" {
			req.Host = u.host
		}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(b) != "direct" {
			return fmt.Errorf("%s (Host %q): %q %v", u.url, u.host, b, err)
		}
	}
	return nil
}
