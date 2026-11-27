//go:build windows

package tunnel_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/service"
	"github.com/kfkmv/android-vpn-client/core/tunnel"
	"github.com/kfkmv/android-vpn-client/core/winnet"
	"github.com/kfkmv/android-vpn-client/core/winsvc"
	"github.com/kfkmv/android-vpn-client/core/winsvc/firewall"
)

// Живой тест системы на Windows (CI windows.yml, шаг «System path through Wintun»; docs/08, «Что проверяет CI»): служба —
// как на компьютере пользователя. Runner службы (winsvc.NewRunner: тот же tunnel.Start, конфиг sing-box, kill switch WFP
// и замер, что у tayra-service.exe), маршруты всего IPv4 и IPv6 (auto_route, мимо TUN — частные сети ленты), DNS адаптера
// 172.19.0.2 с перехватом sing-box, DNS туннеля — DoH по IP через выбранный вход (как winsvc.DefaultTunnelDNS), монитор
// сети службы. Проверки — как у программ пользователя: другими процессами (curl.exe, Resolve-DnsName в PowerShell) и
// сокетами без привязки к интерфейсу — TCP по IP через TUN, DNS на 172.19.0.2, системный резолвер.
//
// Сеть раннера на время теста идёт в туннель лаборатории (как у пользователя — в VPN): тест короткий, kill switch
// (свои GUID теста, не службы) и адаптер снимаются в конце теста и сторожем по сроку (TAYRA_SYS_DEADLINE, 240 с), а шаг
// CI после теста снимает фильтры ещё раз (TestLiveWindowsSystemCleanup) — даже если процесс теста убит.
//
// Сокеты движков привязываются, как у службы, к физическому интерфейсу по монитору сети (winnet.NewProtector,
// IP_UNICAST_IF), а серверы лаборатории слушают адрес этого интерфейса (с привязкой к нему до 127.0.0.1 не дойти).
// TAYRA_SYS_PROTECT=loopback — прежний вариант: серверы на 127.0.0.1, привязка к loopback (winnet.NewFixedProtector).
//
// Переключатели (поиск причины; по умолчанию — как у службы): TAYRA_SYS_KILL=0 — kill switch снимается сразу после
// подключения; TAYRA_SYS_DNSMODE=disabled — DNS адаптера выключен; TAYRA_SYS_ROUTES=test — в TUN только 198.18.0.0/15
// и 2001:db8::/32; TAYRA_SYS_ENDPOINT — вход (lab-1/vless-reality — адаптер Xray, lab-2/anytls — sing-box);
// TAYRA_SYS_TDNS=udp — DNS туннеля — UDP лаборатории вместо DoH; TAYRA_SYS_DRIVER=runner — подключение прямо
// вызовом runner.Start в контексте теста, без автомата подключения службы (по умолчанию — service.Machine, как у службы); TAYRA_SYS_SWITCH — после проверок сменить вход (у
// lab-1 и lab-2 разный IPv6: sing-box перезапускается и создаёт адаптер заново) и проверить снова; TAYRA_SYS_LOG —
// уровень журнала движков (warn, как у службы); TAYRA_SYS_SOAK — сколько ещё держать туннель после проверок, повторяя
// TCP программы раз в 10 с (отказ, который приходит не сразу).
//
// «VPN только для выбранных сайтов» (полевой журнал 0.9.3, 05.11.2026: прямые соединения отказывали «Only one usage of
// each socket address» и «bind: … lacked sufficient buffer space», сайт из списка «Через VPN» показывал настоящий IP):
// TAYRA_SYS_DIRECT=1 — лента с final direct, сайтом лаборатории (LabName) через VPN и правилом direct для
// one.one.one.one; проверки — sysRoundDirect: сайт «через VPN» выходит через ноду лаборатории (её ответ /where — «vpn»),
// прямые соединения программ по IP и по имени доходят до настоящего 1.1.1.1 через физический интерфейс (ответ
// Cloudflare /cdn-cgi/trace, а не цели лаборатории), пачка подряд — без исчерпания портов, IPv6 и UDP мимо VPN — без
// петли через TUN (число привязанных сокетов Protector растёт на единицы, а не на тысячи), TCP программы по IPv6 мимо VPN
// без IPv6 у сети — отказ при установке (шлюз IPv6), а не сброс после рукопожатия. TAYRA_SYS_APPLY=1 — подключение
// с обычной лентой, затем лента меняется при подключённом VPN (final direct, «Доступ к локальной сети» выключен) и
// применяется без отключения (service.Machine.applyFeed: итог settings_apply applied, kill switch — по новой ленте), затем
// те же проверки sysRoundDirect. TAYRA_SYS_NOV6=1 — на время теста у физического адаптера выключается IPv6
// (Disable-NetAdapterBinding ms_tcpip6, как у пользователей с выключенным IPv6): IPV6_UNICAST_IF к нему не ставится.
//
// Только с TAYRA_WINDOWS_SYSTEM=1: тест забирает сеть машины.
func TestLiveWindowsSystem(t *testing.T) {
	if os.Getenv("TAYRA_WINDOWS_SYSTEM") != "1" {
		t.Skip("TAYRA_WINDOWS_SYSTEM is not 1: the test routes the whole network of this machine into a lab tunnel")
	}
	c := sysConfigFromEnv()
	t.Logf("system test: %s", c)
	useTestWFPKeys()
	var routes []string
	if c.routes == "test" {
		routes = []string{"198.18.0.0/15", "2001:db8::/32"}
	}
	tunnel.SetWindowsTunForTest(t, routes, c.dnsMode)

	log := sysLog{}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firewall.Open(exe)
	if err != nil {
		t.Fatalf("wfp: %v", err)
	}
	mon, err := winnet.NewMonitor(log)
	if err != nil {
		t.Fatalf("network monitor: %v", err)
	}
	if c.nov6 == "1" {
		ifc, ok := mon.Default()
		if !ok {
			t.Fatal("no default network on the runner")
		}
		if err := ipv6Binding(ifc.Name, false); err != nil {
			t.Fatalf("ipv6 of %s off: %v", ifc.Name, err)
		}
		t.Cleanup(func() {
			if err := ipv6Binding(ifc.Name, true); err != nil {
				t.Errorf("ipv6 of %s on again: %v", ifc.Name, err)
			}
		})
		waitIPv4(t, mon)
	}
	var prot *winnet.Protector
	var feed []byte
	if c.protect == "loopback" {
		prot = winnet.NewFixedProtector(loopback(t), log)
		feed = tunnel.StartSystemLab(t, "127.0.0.1", c.keep())
	} else {
		prot = winnet.NewProtector(mon, log)
		ifc, ok := mon.Default()
		if !ok {
			t.Fatal("no default network on the runner")
		}
		addr := interfaceIPv4(t, ifc.Index)
		t.Logf("lab on the address of %s (index %d)", ifc.Name, ifc.Index)
		feed = tunnel.StartSystemLab(t, addr, c.keep())
	}
	start0 := feed
	if c.direct == "1" {
		start0 = directFeed(t, feed, true)
	}
	// Ключа WireGuard нет: входы AmneziaWG получают wg_private_key_missing (тест — о пути через TUN, а не о профилях).
	store := &service.MemStore{}
	keys := service.NewWGKeys(store, log)
	tdns := tunnel.LabDoH
	if c.tdns == "udp" {
		tdns = tunnel.LabUDPDNS
	}
	probeURL := "http://" + tunnel.LabName + "/generate_204"
	r := winsvc.NewRunner(log, fw, mon, prot, keys, t.TempDir(), tdns, probeURL, c.logLevel)

	var once sync.Once
	restore := func(why string) {
		once.Do(func() {
			fmt.Printf("system test: restoring the network of the runner (%s)\n", why)
			if err := r.Stop(false); err != nil {
				fmt.Printf("system test: stop: %v\n", err)
			}
			if err := fw.Remove(); err != nil {
				fmt.Printf("system test: wfp remove: %v\n", err)
			}
		})
	}
	watchdog := time.AfterFunc(c.deadline, func() { restore("deadline " + c.deadline.String()) })
	defer func() {
		watchdog.Stop()
		restore("end of the test")
		if err := fw.Close(); err != nil {
			t.Errorf("wfp close: %v", err)
		}
		if err := mon.Close(); err != nil {
			t.Errorf("monitor close: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), c.deadline)
	defer cancel()
	start := time.Now()
	var mc *machineRun
	if c.driver == "machine" {
		// Как служба: автомат подключения (service.Machine) — лента, kill switch, туннель, замер, «подключено». Его операция
		// идёт в своём контексте и отменяет его по завершении (Machine.exec): проверки ниже идут уже после этого.
		mc = connectMachine(t, log, store, start0, r, probeURL)
	} else if err := r.Start(ctx, start0, c.endpoint); err != nil {
		t.Fatalf("start %s: %v", c.endpoint, err)
	}
	t.Logf("tunnel up in %v (%s)", time.Since(start).Round(time.Millisecond), c.driver)
	if c.kill == "0" {
		if err := fw.Remove(); err != nil {
			t.Fatalf("kill switch off: %v", err)
		}
		t.Log("kill switch removed (TAYRA_SYS_KILL=0)")
	}
	var results []string
	switch {
	case c.direct == "1":
		results = sysRoundDirect(ctx, t, r, prot, c.endpoint)
	case c.apply == "1":
		if mc == nil {
			t.Fatal("TAYRA_SYS_APPLY needs the machine driver")
		}
		results = sysRound(ctx, t, r, c, c.endpoint)
		// Замеры соединений программы (не проверки): без смены туннеля (контроль), через смену и во время неё.
		results = append(results, curlPair(t, "keepalive-no-swap", "30/m")())
		keep := curlPair(t, "keepalive-after-apply", "30/m")
		time.Sleep(500 * time.Millisecond)
		var during func() []string
		results = append(results, applyWhileConnected(t, mc, directFeed(t, feed, false), func() { during = startDuringSwap(t) })...)
		results = append(results, keep())
		results = append(results, during()...)
		results = append(results, sysRoundDirect(ctx, t, r, prot, c.endpoint)...)
	default:
		results = sysRound(ctx, t, r, c, c.endpoint)
	}
	if c.switchTo != "" {
		if err := r.Select(c.switchTo); err != nil {
			t.Errorf("select %s: %v", c.switchTo, err)
		} else {
			results = append(results, sysRound(ctx, t, r, c, c.switchTo)...)
		}
	}
	for end := time.Now().Add(c.soak); time.Now().Before(end); {
		time.Sleep(10 * time.Second)
		s := time.Now()
		code, err := curl("http://" + tunnel.LabTarget + "/generate_204")
		res := "ok"
		if err != nil {
			res = "FAIL"
			t.Errorf("soak: app tcp: %v %s", err, code)
		}
		t.Logf("soak: app-tcp-lab-ip %s (%v)", res, time.Since(s).Round(time.Millisecond))
		results = append(results, "soak app-tcp-lab-ip="+res)
	}
	diagnostics(t)
	fmt.Printf("SYSTEM RESULT %s: %s\n", c, strings.Join(results, ", "))
}

// sysRound — замер службы (как у автомата подключения) и проверки системы через вход key.
func sysRound(ctx context.Context, t *testing.T, r service.Runner, c sysConfig, key string) []string {
	var out []string
	add := func(name string, err error, detail string, d time.Duration) {
		res := "ok"
		if err != nil {
			res = "FAIL"
			t.Errorf("%s %s: %v %s", key, name, err, detail)
		}
		t.Logf("%s %s: %s %s (%v)", key, name, res, detail, d.Round(time.Millisecond))
		out = append(out, key+" "+name+"="+res)
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	s := time.Now()
	err := r.Probe(pctx, key)
	cancel()
	add("service-probe", err, "", time.Since(s))

	s = time.Now()
	code, err := curl("http://" + tunnel.LabTarget + "/generate_204")
	add("app-tcp-lab-ip", err, code, time.Since(s))
	if c.routes == "full" {
		s = time.Now()
		code, err = curl("http://1.1.1.1/generate_204")
		add("app-tcp-public-ip", err, code, time.Since(s))
	}
	s = time.Now()
	ip, err := resolveDNSName(tunnel.TunDNS.String())
	add("app-dns-tun", err, ip, time.Since(s))
	if c.dnsMode == "" {
		s = time.Now()
		ip, err = resolveDNSName("")
		add("app-dns-system", err, ip, time.Since(s))
		s = time.Now()
		code, err = curl("http://" + tunnel.LabName + "/generate_204")
		add("app-http-by-name", err, code, time.Since(s))
	}
	s = time.Now()
	err = inProcessHTTP(ctx, "http://"+tunnel.LabTarget+"/generate_204")
	add("unbound-socket-tcp", err, "", time.Since(s))
	s = time.Now()
	addrs, err := inProcessDNS(ctx)
	add("unbound-socket-dns-tun", err, strings.Join(addrs, " "), time.Since(s))
	return out
}

type sysConfig struct {
	kill, dnsMode, routes, endpoint, tdns, switchTo, logLevel, protect, driver string
	direct, apply, nov6                                                        string
	deadline, soak                                                             time.Duration
}

// keep — входы ленты теста: выбранный и тот, на который тест переключается (автомат подключения берёт первый).
func (c sysConfig) keep() []string {
	if c.switchTo != "" {
		return []string{c.endpoint, c.switchTo}
	}
	return []string{c.endpoint}
}

// machineRun — автомат подключения теста, его лента (меняется для TAYRA_SYS_APPLY) и состояния, которые он сообщал.
type machineRun struct {
	m    *service.Machine
	feed *feedStub
	mu   sync.Mutex
	seen []service.Status
}

func (r *machineRun) states(from int) []service.Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen[min(from, len(r.seen)):])
}

// connectMachine — подключение автоматом службы (service.Machine с этим runner), как по «Подключить»: ждёт «подключено»
// или отказ. Лента — от заглушки (адрес ленты устройства в тесте не запрашивается).
func connectMachine(t *testing.T, log engine.Logger, store service.Store, feed []byte, r service.Runner, probeURL string) *machineRun {
	t.Helper()
	cfg := service.Defaults()
	cfg.ProbeURL = probeURL
	mr := &machineRun{feed: &feedStub{body: feed}}
	m := service.New(cfg, log, store, mr.feed, r, func(s service.Status) {
		mr.mu.Lock()
		mr.seen = append(mr.seen, s)
		mr.mu.Unlock()
	})
	mr.m = m
	go m.Run()
	t.Cleanup(m.Close)
	if err := m.SetSource(service.Source{FeedURL: "https://lab.test/feed"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Connect(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		switch st := m.Status(); st.State {
		case service.StateConnected:
			t.Logf("machine: connected through %s", st.Current)
			// Операция подключения кончилась (её контекст отменён) — дальше трафик программ.
			time.Sleep(time.Second)
			return mr
		case service.StateFailed:
			t.Fatalf("machine: connect failed: %s", st.ErrorCode)
		}
	}
	t.Fatalf("machine: not connected in 90 s (state %s)", m.Status().State)
	return nil
}

// feedStub — лента лаборатории вместо запроса к панели (каждый запрос — «новая лента»).
type feedStub struct {
	mu   sync.Mutex
	body []byte
}

func (f *feedStub) Fetch(context.Context, service.Source, string) ([]byte, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.body, "lab", nil
}

func (f *feedStub) set(b []byte) {
	f.mu.Lock()
	f.body = b
	f.mu.Unlock()
}

// directSite — сайт правила direct ленты TAYRA_SYS_DIRECT (настоящий, через физический интерфейс раннера).
const directSite = "one.one.one.one"

// directFeed — лента «VPN только для выбранных сайтов» (vpn_routes_on, как у панели): final direct, сайт лаборатории
// (LabName) — через VPN, directSite — правилом direct; lan — «Доступ к локальной сети без VPN» (выключен — частных
// сетей в tun_exclude нет, как у панели).
func directFeed(t *testing.T, feed []byte, lan bool) []byte {
	t.Helper()
	var c nativev1.Config
	if err := json.Unmarshal(feed, &c); err != nil {
		t.Fatal(err)
	}
	c.Settings.LANBypass = lan
	if !lan {
		c.Settings.Routing.TunExclude = []string{}
	}
	c.Settings.Routing.Final = "direct"
	c.Settings.Routing.Rules = []nativev1.RouteRule{{Outbound: "vpn", DomainSuffix: []string{tunnel.LabName}},
		{Outbound: "direct", DomainSuffix: []string{directSite}}}
	out, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// applyWhileConnected — новая лента при подключённом VPN (как «Настройки устройства» → feed.refresh): автомат применяет
// её без отключения — итог settings_apply applied, между «подключено» до и после — только reconnecting и probing, kill
// switch — по новой ленте (строка журнала «kill switch on: … lan false»).
func applyWhileConnected(t *testing.T, mc *machineRun, feed []byte, started func()) []string {
	t.Helper()
	from := len(mc.states(0))
	lines := sysLines.n()
	mc.feed.set(feed)
	s := time.Now()
	if _, err := mc.m.RefreshFeed(context.Background()); err != nil {
		t.Fatalf("feed refresh: %v", err)
	}
	// Автомат уже меняет туннель (операция applyFeed в очереди): замеры соединений во время смены.
	started()
	res := "ok"
	var st service.Status
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		st = mc.m.Status()
		if st.SettingsApply != nil && st.State != service.StateReconnecting && st.State != service.StateProbing {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("settings not applied in 90 s: state %s", st.State)
		}
	}
	var path []string
	for _, x := range mc.states(from) {
		if len(path) == 0 || path[len(path)-1] != x.State {
			path = append(path, x.State)
		}
		if x.State == service.StateDisconnected || x.State == service.StateDisconnecting || x.State == service.StateFailed {
			res = "FAIL"
		}
	}
	if st.State != service.StateConnected || st.SettingsApply.Result != service.ApplyApplied || st.KillSwitch != service.KillSwitchOn {
		res = "FAIL"
	}
	if !sysLines.hasSince(lines, "kill switch on: ") || !sysLines.hasSince(lines, "lan false") ||
		!sysLines.hasSince(lines, "service anywhere true") {
		res = "FAIL"
		t.Errorf("the kill switch of the new feed is not in the journal")
	}
	if res != "ok" {
		t.Errorf("apply while connected: state %s, apply %+v, states %v", st.State, st.SettingsApply, path)
	}
	t.Logf("apply while connected: %s in %v, states %v, apply %+v", res, time.Since(s).Round(time.Millisecond), path, st.SettingsApply)
	time.Sleep(time.Second)
	return []string{"apply-while-connected=" + res}
}

// Замеры соединений программы через смену туннеля (не проверки; полевой отчёт 05.11.2026: после применения настроек
// переключатель был недоступен ~10 с — запрос PATCH интерфейса ждал). Программа — curl.exe (не сокет службы, как
// Tayra.exe), адрес — цель лаборатории по имени (правило vpn ленты «только выбранные сайты»). Итоги — в SYSTEM RESULT и в
// сводке CI, время — в строке журнала теста.

// curlPair — два запроса curl.exe одним соединением с паузой по rate (--rate 30/m — 2 с), если curl считает его живым.
// Ответ функции ждёт второй запрос: reused — соединение пережило паузу (и смену туннеля, если она была между запросами);
// fresh — curl открыл новое (долго — прежнее соединение молча пропало, и curl ждал сдачи TCP); fail — второй запрос не
// прошёл. В скобках — сколько шёл второй запрос.
func curlPair(t *testing.T, label, rate string) func() string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	url := "http://" + tunnel.LabName + "/where"
	cmd := exec.CommandContext(ctx, "curl.exe", "-4", "-sS", "--rate", rate, "--max-time", "60",
		"--resolve", tunnel.LabName+":80:"+tunnel.LabTarget,
		"-o", "NUL", "-o", "NUL", "-w", "%{num_connects} %{time_total} %{http_code}\\n", url, url)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	if err := cmd.Start(); err != nil {
		cancel()
		t.Logf("keep-alive %s: curl did not start: %v", label, err)
		return func() string { return label + "=not-run" }
	}
	return func() string {
		err := cmd.Wait()
		cancel()
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		res := "fail"
		if len(lines) >= 2 {
			var conns int
			var total float64
			var code string
			if _, serr := fmt.Sscanf(lines[len(lines)-1], "%d %f %s", &conns, &total, &code); serr == nil && code == "200" {
				res = map[bool]string{true: "reused", false: "fresh"}[conns == 0] + fmt.Sprintf("(%.2fs)", total)
			}
		}
		t.Logf("keep-alive %s: %s in %v; curl: %q (err %v)", label, res, time.Since(start).Round(time.Millisecond),
			out.String(), err)
		return label + "=" + res
	}
}

// swapProbeDelays — когда после начала применения ленты (feed.refresh ответил, автомат уже меняет туннель) программа
// открывает новое соединение: попадает в окно, когда kill switch держит без туннеля и TUN заменяется (в CI — около
// 0,1–0,9 с), и сразу после него.
var swapProbeDelays = []time.Duration{0, 150 * time.Millisecond, 300 * time.Millisecond, 500 * time.Millisecond,
	800 * time.Millisecond, 1200 * time.Millisecond, 2 * time.Second}

// startDuringSwap — новые соединения curl.exe во время смены туннеля и сразу после неё (как PATCH интерфейса,
// отправленный, пока служба применяет настройки или сразу после «Настройки применены»): по каждой отметке — два запроса:
// по адресу (--resolve, только TCP) и по имени через DNS системы (как getaddrinfo Tayra.exe: DNS адаптера TUN, DoH
// туннеля). Время — time_namelookup, time_connect, time_total; итог запроса. Ответ функции ждёт все запросы.
func startDuringSwap(t *testing.T) func() []string {
	t.Helper()
	type res struct {
		out string
		err error
		d   time.Duration
	}
	type probe struct {
		at     time.Duration
		byName bool
		got    chan res
	}
	var probes []probe
	url := "http://" + tunnel.LabName + "/where"
	begin := time.Now()
	for _, d := range swapProbeDelays {
		for _, byName := range []bool{false, true} {
			p := probe{at: d, byName: byName, got: make(chan res, 1)}
			probes = append(probes, p)
			go func() {
				time.Sleep(p.at - time.Since(begin))
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				args := []string{"-4", "-sS", "--connect-timeout", "30", "--max-time", "45", "-o", "NUL",
					"-w", "%{time_namelookup} %{time_connect} %{time_total} %{http_code}", url}
				if !p.byName {
					args = append([]string{"--resolve", tunnel.LabName + ":80:" + tunnel.LabTarget}, args...)
				}
				s := time.Now()
				out, err := exec.CommandContext(ctx, "curl.exe", args...).CombinedOutput()
				p.got <- res{strings.TrimSpace(string(out)), err, time.Since(s)}
			}()
		}
	}
	return func() []string {
		var out []string
		for _, p := range probes {
			r := <-p.got
			how := map[bool]string{true: "by name", false: "by address"}[p.byName]
			t.Logf("connection during the swap (+%v, %s): curl %q in %v (err %v)", p.at, how, r.out,
				r.d.Round(time.Millisecond), r.err)
			v := "fail"
			if r.err == nil && strings.HasSuffix(r.out, " 200") {
				v = "ok"
			}
			out = append(out, fmt.Sprintf("during-swap+%dms-%s=%s(%.2fs)", p.at.Milliseconds(),
				map[bool]string{true: "name", false: "ip"}[p.byName], v, r.d.Seconds()))
		}
		return out
	}
}

// sysRoundDirect — проверки «VPN только для выбранных сайтов» (TAYRA_SYS_DIRECT, TAYRA_SYS_APPLY): сайт правила vpn —
// через ноду лаборатории, final direct и правило direct — до настоящего 1.1.1.1 через физический интерфейс, без петли
// через TUN (рост Protector.Count на пачку соединений — единицы на соединение).
func sysRoundDirect(ctx context.Context, t *testing.T, r service.Runner, prot *winnet.Protector, key string) []string {
	var out []string
	add := func(name string, err error, detail string, d time.Duration) {
		res := "ok"
		if err != nil {
			res = "FAIL"
			t.Errorf("%s %s: %v %s", key, name, err, detail)
		}
		t.Logf("%s %s: %s %s (%v)", key, name, res, detail, d.Round(time.Millisecond))
		out = append(out, key+" "+name+"="+res)
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	s := time.Now()
	err := r.Probe(pctx, key)
	cancel()
	add("service-probe", err, "", time.Since(s))

	// Сайт «Через VPN»: имя — DNS туннеля, соединение — правило vpn по имени (sniff HTTP), выход — нода лаборатории.
	s = time.Now()
	body, err := curlBody("http://" + tunnel.LabName + "/where")
	if err == nil && body != "vpn" {
		err = fmt.Errorf("answer %q, not the lab node", body)
	}
	add("vpn-site-via-node", err, "", time.Since(s))

	// Мимо VPN по IP (final direct): ответ настоящего Cloudflare, а не цели лаборатории (её TLS на 443 нет). По HTTPS:
	// по HTTP 1.1.1.1 отвечает 301 на https.
	n0 := prot.Count()
	s = time.Now()
	body, err = curlBody("https://1.1.1.1/cdn-cgi/trace")
	if err == nil && !strings.Contains(body, "h=1.1.1.1") {
		err = fmt.Errorf("answer %q is not of 1.1.1.1", firstLine(body))
	}
	add("direct-ip-physical", err, fmt.Sprintf("+%d protected socket(s)", prot.Count()-n0), time.Since(s))

	// Мимо VPN по имени (правило direct): sniff HTTP даёт имя, правило direct — физический интерфейс.
	s = time.Now()
	body, err = curlBody("https://"+directSite+"/cdn-cgi/trace", "--resolve", directSite+":443:1.1.1.1")
	if err == nil && !strings.Contains(body, "h="+directSite) {
		err = fmt.Errorf("answer %q is not of %s", firstLine(body), directSite)
	}
	add("direct-site-physical", err, "", time.Since(s))

	// Пачка прямых соединений подряд: без исчерпания портов и без петли (единицы сокетов на соединение).
	n1 := prot.Count()
	s = time.Now()
	var fails int
	var last error
	const burst = 30
	for range burst {
		if _, err := curlBody("https://1.1.1.1/cdn-cgi/trace"); err != nil {
			fails++
			last = err
		}
	}
	d := prot.Count() - n1
	err = nil
	switch {
	case fails > 0:
		err = fmt.Errorf("%d of %d failed, last: %v", fails, burst, last)
	case d > 8*burst:
		err = fmt.Errorf("%d protected sockets for %d connections: a loop through the tun", d, burst)
	}
	add("direct-burst", err, fmt.Sprintf("+%d protected socket(s) for %d connections", d, burst), time.Since(s))

	// IPv6 мимо VPN: у раннера IPv6 в интернет нет — соединение отказывает (или проходит, если есть), но без петли через
	// TUN: сокет sing-box с двумя семействами не уходит по маршрутам системы обратно в TUN.
	n2 := prot.Count()
	s = time.Now()
	_, err6 := curlBody("-6", "https://[2606:4700:4700::1111]/cdn-cgi/trace")
	time.Sleep(2 * time.Second)
	d = prot.Count() - n2
	detail := fmt.Sprintf("+%d protected socket(s), curl: %v", d, err6)
	err = nil
	if d > 20 {
		err = fmt.Errorf("%d protected sockets for one ipv6 connection: a loop through the tun", d)
	}
	add("direct-ipv6-no-loop", err, detail, time.Since(s))

	// IPv6 мимо VPN программой: отказ при установке (шлюз IPv6), а не «соединение установлено, затем сброс» (полевой
	// журнал 0.9.3+25: Wi-Fi без IPv6, Chrome «Соединение было неожиданно прервано»; проверка выше этого не ловила —
	// curl -6 лишь отказывал). Есть IPv6 у сети раннера — TLS до 1.1.1.1 по IPv6 проходит мимо VPN.
	s = time.Now()
	detail, err = directIPv6AtSetup("[2606:4700:4700::1111]:443", directSite)
	add("direct-ipv6-refused-at-setup", err, detail, time.Since(s))

	// UDP мимо VPN (как QUIC программ) по IPv4 и IPv6 сокетом без привязки: без петли.
	n3 := prot.Count()
	s = time.Now()
	for _, a := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		if err := udpBurst(a, 5); err != nil {
			t.Logf("udp to %s: %v", a, err)
		}
	}
	time.Sleep(3 * time.Second)
	d = prot.Count() - n3
	err = nil
	if d > 40 {
		err = fmt.Errorf("%d protected sockets for 10 udp datagrams: a loop through the tun", d)
	}
	add("direct-udp-no-loop", err, fmt.Sprintf("+%d protected socket(s)", d), time.Since(s))

	s = time.Now()
	ip, err := resolveDNSName("")
	add("app-dns-system", err, ip, time.Since(s))
	return out
}

// directIPv6AtSetup — TCP программы по IPv6 мимо VPN к addr: отказ при установке (WSAECONNREFUSED: RST на SYN; Windows
// повторяет SYN после RST, поэтому до 4 с; Chrome переходит на IPv4 через 300 мс, пока IPv6 не установлен) — ok; установилось — TLS с именем sni должен пройти (IPv6 у сети есть), иначе
// это ошибка отчёта: соединение «открыто», затем сброс.
func directIPv6AtSetup(addr, sni string) (string, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	start := time.Now()
	c, err := d.Dial("tcp", addr)
	took := time.Since(start)
	if err != nil {
		// WSAENETUNREACH — адрес не в TUN (TAYRA_SYS_ROUTES=test), и у сети раннера IPv6 нет: система отказывает сама, так же
		// сразу — программа так же переходит на IPv4.
		if (errors.Is(err, windows.WSAECONNREFUSED) || errors.Is(err, windows.WSAENETUNREACH)) && took < 4*time.Second {
			return fmt.Sprintf("refused at setup in %v (%v)", took.Round(time.Millisecond), err), nil
		}
		return "", fmt.Errorf("%v in %v, want refused at setup", err, took)
	}
	defer c.Close() //nolint:errcheck // соединение проверки
	tc := tls.Client(c, &tls.Config{ServerName: sni})
	if err := tc.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return "", err
	}
	if err := tc.Handshake(); err != nil {
		return "", fmt.Errorf("tcp established in %v, then tls: %w: the app got a reset after connecting (no ipv6 gate)", took, err)
	}
	return "ipv6 outside the tunnel works: tls ok", nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// curlBody — GET программой curl.exe (IPv4, если в args нет -6): тело ответа 2xx.
func curlBody(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// --ssl-no-revoke: проверка отзыва schannel ходила бы ещё и к адресам CRL — тест не о ней.
	a := []string{"-sS", "--ssl-no-revoke", "--max-time", "10", "-w", "\n%{http_code}"}
	if !slices.Contains(args, "-6") {
		a = append(a, "-4")
	}
	out, err := exec.CommandContext(ctx, "curl.exe", append(a, args...)...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("curl %v: %w (%s)", args, err, firstLine(s))
	}
	i := strings.LastIndex(s, "\n")
	body, code := "", s
	if i >= 0 {
		body, code = strings.TrimSpace(s[:i]), s[i+1:]
	}
	if !strings.HasPrefix(code, "2") {
		return body, fmt.Errorf("curl %v: http %s", args, code)
	}
	return body, nil
}

// udpBurst — n датаграмм на addr сокетом без привязки (системные маршруты — в TUN).
func udpBurst(addr string, n int) error {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return err
	}
	defer c.Close() //nolint:errcheck // датаграммы уже отправлены
	for range n {
		if _, err := c.Write([]byte("tayra system test: not quic")); err != nil {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

// ipv6Binding — IPv6 (ms_tcpip6) у адаптера alias: выключить или включить снова (TAYRA_SYS_NOV6).
func ipv6Binding(alias string, on bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	verb := map[bool]string{true: "Enable", false: "Disable"}[on]
	cmd := fmt.Sprintf("%s-NetAdapterBinding -Name '%s' -ComponentID ms_tcpip6 -ErrorAction Stop", verb, strings.ReplaceAll(alias, "'", "''"))
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", cmd, err, strings.TrimSpace(string(out)))
	}
	fmt.Printf("system test: %s ok\n", cmd)
	return nil
}

// waitIPv4 — сеть по умолчанию снова есть (после смены привязки адаптера), до 30 с.
func waitIPv4(t *testing.T, mon *winnet.Monitor) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if _, ok := mon.Default(); ok {
			if _, err := net.DialTimeout("tcp", "1.1.1.1:80", 3*time.Second); err == nil {
				return
			}
		}
	}
	t.Fatal("no network 30 s after the ipv6 binding change")
}

func (c sysConfig) String() string {
	return fmt.Sprintf("driver=%s kill=%s dns_mode=%s routes=%s endpoint=%s tunnel_dns=%s protect=%s switch=%s soak=%v "+
		"direct=%s apply=%s nov6=%s", c.driver, c.kill, cmpOr(c.dnsMode, "hijack"), c.routes, c.endpoint, c.tdns, c.protect,
		cmpOr(c.switchTo, "-"), c.soak, cmpOr(c.direct, "0"), cmpOr(c.apply, "0"), cmpOr(c.nov6, "0"))
}

func sysConfigFromEnv() sysConfig {
	c := sysConfig{kill: cmpOr(os.Getenv("TAYRA_SYS_KILL"), "1"), dnsMode: os.Getenv("TAYRA_SYS_DNSMODE"),
		routes: cmpOr(os.Getenv("TAYRA_SYS_ROUTES"), "full"), endpoint: cmpOr(os.Getenv("TAYRA_SYS_ENDPOINT"), "lab-1/vless-reality"),
		tdns: cmpOr(os.Getenv("TAYRA_SYS_TDNS"), "doh"), switchTo: os.Getenv("TAYRA_SYS_SWITCH"),
		logLevel: cmpOr(os.Getenv("TAYRA_SYS_LOG"), winsvc.EngineLogLevel), protect: cmpOr(os.Getenv("TAYRA_SYS_PROTECT"), "real"),
		driver: cmpOr(os.Getenv("TAYRA_SYS_DRIVER"), "machine"), direct: os.Getenv("TAYRA_SYS_DIRECT"),
		apply: os.Getenv("TAYRA_SYS_APPLY"), nov6: os.Getenv("TAYRA_SYS_NOV6"),
		deadline: 240 * time.Second}
	if d, err := time.ParseDuration(os.Getenv("TAYRA_SYS_SOAK")); err == nil && d > 0 {
		c.soak = d
	}
	if d, err := time.ParseDuration(os.Getenv("TAYRA_SYS_DEADLINE")); err == nil && d > 0 {
		c.deadline = d
	}
	c.deadline += c.soak
	return c
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// curl — HTTP-запрос программой curl.exe (как браузер: свой процесс, системные маршруты, IPv4).
func curl(url string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl.exe", "-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10", url).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("curl %s: %w", url, err)
	}
	if s != "204" {
		return s, fmt.Errorf("curl %s: http %s", url, s)
	}
	return s, nil
}

// resolveDNSName — A-запись LabName через Resolve-DnsName (DNS-клиент Windows); server "" — системный резолвер.
func resolveDNSName(server string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := "(Resolve-DnsName -Name " + tunnel.LabName + " -Type A -DnsOnly -QuickTimeout -ErrorAction Stop"
	if server != "" {
		cmd += " -Server " + server
	}
	cmd += " | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress"
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("resolve-dnsname (server %q): %w", server, err)
	}
	if s != tunnel.LabTarget {
		return s, fmt.Errorf("resolve-dnsname (server %q): answer %q", server, s)
	}
	return s, nil
}

// inProcessHTTP — HTTP сокетом без привязки к интерфейсу (системный маршрут, как у программы).
func inProcessHTTP(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil}}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return nil
}

// inProcessDNS — A-запрос на DNS адаптера TUN сокетом без привязки.
func inProcessDNS(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", net.JoinHostPort(tunnel.TunDNS.String(), "53"))
	}}
	addrs, err := res.LookupHost(ctx, tunnel.LabName)
	if err == nil && (len(addrs) != 1 || addrs[0] != tunnel.LabTarget) {
		err = fmt.Errorf("answer %v", addrs)
	}
	return addrs, err
}

// diagnostics — состояние адаптера и маршрутов (в журнал теста, для разбора отказа).
func diagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := `$ErrorActionPreference='Continue';
Get-NetIPInterface -InterfaceAlias Tayra | Format-Table -AutoSize ifIndex,AddressFamily,NlMtu,InterfaceMetric,Forwarding,ConnectionState | Out-String -Width 200;
Get-NetIPAddress -InterfaceAlias Tayra | Format-Table -AutoSize IPAddress,PrefixLength,AddressState | Out-String -Width 200;
Get-DnsClientServerAddress -InterfaceAlias Tayra | Format-Table -AutoSize | Out-String -Width 200;
Find-NetRoute -RemoteIPAddress 1.1.1.1 | Format-List InterfaceAlias,IPAddress,DestinationPrefix,NextHop,RouteMetric | Out-String -Width 200;
Find-NetRoute -RemoteIPAddress 198.18.0.10 | Format-List InterfaceAlias,IPAddress,DestinationPrefix,NextHop,RouteMetric | Out-String -Width 200;
Get-NetRoute -InterfaceAlias Tayra -AddressFamily IPv4 | Select-Object -First 40 | Format-Table -AutoSize DestinationPrefix,NextHop,RouteMetric | Out-String -Width 200;
Get-NetConnectionProfile | Format-Table -AutoSize | Out-String -Width 200`
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput()
	t.Logf("diagnostics (err %v):\n%s", err, out)
}

// TestLiveWindowsSystemCleanup — снять kill switch теста системы (свои GUID теста), если процесс теста не успел: шаг CI
// после TestLiveWindowsSystem (if: always()).
func TestLiveWindowsSystemCleanup(t *testing.T) {
	if os.Getenv("TAYRA_WINDOWS_SYSTEM") != "1" {
		t.Skip("TAYRA_WINDOWS_SYSTEM is not 1")
	}
	useTestWFPKeys()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firewall.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	installed, n, err := fw.State()
	t.Logf("kill switch of the system test: installed %t, %d filter(s), err %v", installed, n, err)
	if err := fw.Remove(); err != nil {
		t.Fatal(err)
	}
}

// useTestWFPKeys — свои provider и sublayer теста: объекты службы TayraVpn на этой машине тест не трогает.
func useTestWFPKeys() {
	firewall.ProviderKey = windows.GUID{Data1: 0x5a1f2e10, Data2: 0x7b3c, Data3: 0x4d21, Data4: [8]byte{0x9e, 0x01, 0x53, 0x59, 0x53, 0x54, 0x45, 0x4d}}
	firewall.SublayerKey = windows.GUID{Data1: 0x5a1f2e11, Data2: 0x7b3c, Data3: 0x4d21, Data4: [8]byte{0x9e, 0x01, 0x53, 0x59, 0x53, 0x54, 0x45, 0x4d}}
}

// interfaceIPv4 — первый IPv4 интерфейса index (адрес серверов лаборатории при привязке к физическому интерфейсу).
func interfaceIPv4(t *testing.T, index int) string {
	t.Helper()
	ifc, err := net.InterfaceByIndex(index)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	t.Fatalf("interface %s has no IPv4 address", ifc.Name)
	return ""
}

func loopback(t *testing.T) winnet.Interface {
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

// sysLog — журнал службы в тесте: строки сразу в вывод (тест может зависнуть, а строки нужны для разбора) и в sysLines.
type sysLog struct{}

func (sysLog) Log(level, message string) {
	fmt.Printf("journal %s %s %s\n", time.Now().Format("15:04:05.000"), level, message)
	sysLines.add(message)
}

// sysLines — строки журнала службы теста (проверка kill switch новой ленты).
var sysLines lineLog

type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) add(s string) {
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
}

func (l *lineLog) n() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.lines)
}

// hasSince — строка с sub среди строк с номера from.
func (l *lineLog) hasSince(from int, sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines[min(from, len(l.lines)):], func(x string) bool { return strings.Contains(x, sub) })
}

var _ engine.Logger = sysLog{}
