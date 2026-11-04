//go:build windows

package tunnel_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kfkmv/android-vpn-client/core/engine"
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
	if c.driver == "machine" {
		// Как служба: автомат подключения (service.Machine) — лента, kill switch, туннель, замер, «подключено». Его операция
		// идёт в своём контексте и отменяет его по завершении (Machine.exec): проверки ниже идут уже после этого.
		connectMachine(t, log, store, feed, r, probeURL)
	} else if err := r.Start(ctx, feed, c.endpoint); err != nil {
		t.Fatalf("start %s: %v", c.endpoint, err)
	}
	t.Logf("tunnel up in %v (%s)", time.Since(start).Round(time.Millisecond), c.driver)
	if c.kill == "0" {
		if err := fw.Remove(); err != nil {
			t.Fatalf("kill switch off: %v", err)
		}
		t.Log("kill switch removed (TAYRA_SYS_KILL=0)")
	}
	results := sysRound(ctx, t, r, c, c.endpoint)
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
	deadline, soak                                                             time.Duration
}

// keep — входы ленты теста: выбранный и тот, на который тест переключается (автомат подключения берёт первый).
func (c sysConfig) keep() []string {
	if c.switchTo != "" {
		return []string{c.endpoint, c.switchTo}
	}
	return []string{c.endpoint}
}

// connectMachine — подключение автоматом службы (service.Machine с этим runner), как по «Подключить»: ждёт «подключено»
// или отказ. Лента — от заглушки (адрес ленты устройства в тесте не запрашивается).
func connectMachine(t *testing.T, log engine.Logger, store service.Store, feed []byte, r service.Runner, probeURL string) {
	t.Helper()
	cfg := service.Defaults()
	cfg.ProbeURL = probeURL
	m := service.New(cfg, log, store, feedStub{feed}, r, func(service.Status) {})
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
			return
		case service.StateFailed:
			t.Fatalf("machine: connect failed: %s", st.ErrorCode)
		}
	}
	t.Fatalf("machine: not connected in 90 s (state %s)", m.Status().State)
}

// feedStub — лента лаборатории вместо запроса к панели.
type feedStub struct{ body []byte }

func (f feedStub) Fetch(context.Context, service.Source, string) ([]byte, string, error) {
	return f.body, "lab", nil
}

func (c sysConfig) String() string {
	return fmt.Sprintf("driver=%s kill=%s dns_mode=%s routes=%s endpoint=%s tunnel_dns=%s protect=%s switch=%s soak=%v", c.driver,
		c.kill, cmpOr(c.dnsMode, "hijack"), c.routes, c.endpoint, c.tdns, c.protect, cmpOr(c.switchTo, "-"), c.soak)
}

func sysConfigFromEnv() sysConfig {
	c := sysConfig{kill: cmpOr(os.Getenv("TAYRA_SYS_KILL"), "1"), dnsMode: os.Getenv("TAYRA_SYS_DNSMODE"),
		routes: cmpOr(os.Getenv("TAYRA_SYS_ROUTES"), "full"), endpoint: cmpOr(os.Getenv("TAYRA_SYS_ENDPOINT"), "lab-1/vless-reality"),
		tdns: cmpOr(os.Getenv("TAYRA_SYS_TDNS"), "doh"), switchTo: os.Getenv("TAYRA_SYS_SWITCH"),
		logLevel: cmpOr(os.Getenv("TAYRA_SYS_LOG"), winsvc.EngineLogLevel), protect: cmpOr(os.Getenv("TAYRA_SYS_PROTECT"), "real"),
		driver:   cmpOr(os.Getenv("TAYRA_SYS_DRIVER"), "machine"),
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

// sysLog — журнал службы в тесте: строки сразу в вывод (тест может зависнуть, а строки нужны для разбора).
type sysLog struct{}

func (sysLog) Log(level, message string) {
	fmt.Printf("journal %s %s %s\n", time.Now().Format("15:04:05.000"), level, message)
}

var _ engine.Logger = sysLog{}
