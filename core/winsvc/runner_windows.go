//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
	"github.com/kfkmv/android-vpn-client/core/tunnel"
	"github.com/kfkmv/android-vpn-client/core/winnet"
	"github.com/kfkmv/android-vpn-client/core/winsvc/firewall"
)

// runner — service.Runner службы Windows: туннель ядра (tunnel.Start с Wintun) и kill switch WFP (firewall).
// Порядок подключения (docs/08, «Kill switch»): сначала фильтры «держать» (всё закрыто, кроме DNS службы для имён нод,
// loopback, DHCP и сетей мимо VPN), затем туннель (имена нод — DNS сети мимо TUN, адаптер Wintun, маршруты), затем
// фильтры «туннель работает» (TUN и адреса входов нод) — одной транзакцией вместо прежних, без окна без фильтров.
type runner struct {
	log      engine.Logger
	mon      *winnet.Monitor
	prot     *winnet.Protector
	fw       *firewall.Firewall
	fwErr    error
	monErr   error
	keys     *service.WGKeys
	cacheDir string
	dns      string
	probeURL string
	// logLevel — уровень журнала движков: у службы — EngineLogLevel (подробности соединений с адресами не нужны); другой
	// задаёт только живой тест системы (NewRunner), чтобы видеть соединения sing-box.
	logLevel string

	mu    sync.Mutex
	t     *tunnel.Tunnel
	rules firewall.Rules
}

var _ service.Runner = (*runner)(nil)

// EngineLogLevel — уровень журнала движков службы (tunnel.Options.LogLevel; docs/07, «Служба Windows»).
const EngineLogLevel = "warn"

// NewRunner — runner службы по готовым частям: сессия WFP fw, монитор сети mon, защита сокетов prot (NewProtector по mon
// или NewFixedProtector), ключи WireGuard keys, папка кэша sing-box, DNS туннеля, адрес замера и уровень журнала движков.
// Служба собирает свой runner по шагам (service_windows.go: WFP — первым, монитор — после «держать при включении»), живой
// тест системы на раннере CI (core/tunnel, live_system_windows_test.go) — этой функцией: Start, Probe, Select и Stop у них
// один код, тот же конфиг sing-box, тот же kill switch.
func NewRunner(log engine.Logger, fw *firewall.Firewall, mon *winnet.Monitor, prot *winnet.Protector, keys *service.WGKeys,
	cacheDir, dns, probeURL, logLevel string) service.Runner {
	return &runner{log: log, fw: fw, mon: mon, prot: prot, keys: keys, cacheDir: cacheDir, dns: dns, probeURL: probeURL,
		logLevel: logLevel}
}

// platform — tunnel.Platform службы: protect — привязка к сети мимо TUN, DNS имён нод — через неё же.
type platform struct {
	log  engine.Logger
	prot *winnet.Protector
}

func (p platform) Protect(fd uintptr) bool   { return p.prot.Protect(fd) }
func (p platform) Log(level, message string) { p.log.Log(level, message) }
func (p platform) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return p.prot.Resolve(ctx, host)
}

// MinWindowsBuild — Windows 10 1809 (сборка 17763): с неё есть SetInterfaceDnsSettings. На более старых sing-tun
// (internal/winipcfg) ставит DNS адаптера запасным путём — запуском netsh.exe, а служба процессы не запускает (правила
// проекта, docs/08): туннель на них не запускается. Поддерживаются Windows 10 22H2 (19045) и 11.
const MinWindowsBuild = 17763

func (r *runner) ready() error {
	if v := windows.RtlGetVersion(); v.BuildNumber < MinWindowsBuild {
		return coreerr.New(coreerr.NotSupportedOnWindows, "windows build %d: the tunnel needs windows 10 1809 (build %d) or newer",
			v.BuildNumber, MinWindowsBuild)
	}
	if r.monErr != nil {
		return &service.CodeError{Code: service.CodeNetworkUnavailable, Message: "network monitor: " + redact.Line(r.monErr.Error())}
	}
	if r.fwErr != nil {
		return &service.CodeError{Code: service.CodeKillSwitchFailed, Message: "wfp: " + redact.Line(r.fwErr.Error())}
	}
	return nil
}

// holdRules — правила kill switch без туннеля по настройкам ленты: локальная сеть (lan_bypass), сети tun_exclude.
func holdRules(feed []byte) (firewall.Rules, error) {
	f, err := nativev1.Parse(feed)
	if err != nil {
		return firewall.Rules{}, err
	}
	var r firewall.Rules
	if s := f.Config.Settings; s != nil {
		r.LAN = s.LANBypass
		for _, c := range s.Routing.TunExclude {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return firewall.Rules{}, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "routing.tun_exclude")
			}
			r.Exclude = append(r.Exclude, p.Masked())
		}
		r.ServiceAnywhere = s.Routing.Final == "direct" || slices.ContainsFunc(s.Routing.Rules, func(x nativev1.RouteRule) bool { return x.Outbound == "direct" })
	}
	return r, nil
}

func (r *runner) apply(rules firewall.Rules, what string) error {
	n, err := r.fw.Apply(rules)
	if err != nil {
		r.log.Log(engine.LevelError, fmt.Sprintf("kill switch (%s) is not applied: %s", what, redact.Line(err.Error())))
		return &service.CodeError{Code: service.CodeKillSwitchFailed, Message: redact.Line(err.Error())}
	}
	r.log.Log(engine.LevelInfo, fmt.Sprintf("kill switch %s: %d wfp filter(s): tun %t, %d node address(es), service anywhere %t, lan %t, %d excluded network(s); service sockets matched by %s",
		what, n, rules.TunLUID != 0, len(rules.Nodes), rules.ServiceAnywhere, rules.LAN, len(rules.Exclude), r.fw.Who))
	return nil
}

// Hold — kill switch «держать» без туннеля (подключение при включении компьютера, service.Machine.HoldAtBoot): те же
// правила, что первый шаг Start, — локальная сеть и tun_exclude из ленты, сокеты службы — только DNS имён нод. Нужна
// только сессия WFP: монитор сети и сборка Windows проверяются при подключении (Start).
func (r *runner) Hold(feed []byte) error {
	if r.fwErr != nil {
		return &service.CodeError{Code: service.CodeKillSwitchFailed, Message: "wfp: " + redact.Line(r.fwErr.Error())}
	}
	h, err := holdRules(feed)
	if err != nil {
		return err
	}
	h.ServiceAnywhere = false
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.apply(h, "holding (connect at windows start)"); err != nil {
		return err
	}
	r.rules = h
	return nil
}

func (r *runner) Start(ctx context.Context, feed []byte, key string) error {
	if err := r.ready(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	hold, err := holdRules(feed)
	if err != nil {
		return err
	}
	// Без туннеля сокеты службы к нодам ещё не нужны: только DNS имён нод (правило firewall) и сети мимо VPN.
	direct := hold.ServiceAnywhere
	hold.ServiceAnywhere = false
	// Туннель уже работает (новая лента при подключённом VPN — service.Machine.applyFeed, или переподключение): сначала
	// kill switch «держать» по новой ленте, затем прежний туннель закрывается — в промежутке без TUN ничего не уходит мимо
	// туннеля, а локальная сеть и сети мимо VPN — уже по новой ленте (docs/08, «Служба: автомат»).
	what := "holding (tunnel starting)"
	if r.t != nil {
		what = "holding (the running tunnel is replaced)"
	}
	if err := r.apply(hold, what); err != nil {
		return err
	}
	r.rules = hold
	if r.t != nil {
		if err := r.t.Close(); err != nil {
			r.log.Log(engine.LevelWarn, "tunnel: close before a new start: "+redact.Line(err.Error()))
		}
		r.t = nil
	}
	start := time.Now()
	t, err := tunnel.Start(ctx, 0, feed, tunnel.Options{DNS: r.dns, Endpoint: key, WGPrivateKey: r.keys.Private(),
		CacheDir: r.cacheDir, LogLevel: r.logLevel}, platform{log: r.log, prot: r.prot})
	if err != nil {
		return err
	}
	ifc, err := net.InterfaceByName(tunnel.TunInterfaceName)
	var luid uint64
	if err == nil {
		luid, err = firewall.InterfaceLUID(ifc.Index)
	}
	if err != nil {
		return errors.Join(&service.CodeError{Code: service.CodeKillSwitchFailed, Message: "tun adapter is not found: " + redact.Line(err.Error())}, t.Close())
	}
	on := hold
	on.TunLUID, on.ServiceAnywhere = luid, direct
	for _, s := range t.Servers() {
		on.Nodes = append(on.Nodes, s.Addr())
	}
	if err := r.apply(on, "on"); err != nil {
		return errors.Join(err, t.Close())
	}
	r.t, r.rules = t, on
	r.log.Log(engine.LevelInfo, fmt.Sprintf("tunnel up in %d ms: wintun %s (index %d), %d socket(s) bound outside the tunnel so far",
		time.Since(start).Milliseconds(), tunnel.TunInterfaceName, ifc.Index, r.prot.Count()))
	return nil
}

func (r *runner) tunnel() (*tunnel.Tunnel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.t == nil {
		return nil, coreerr.New(coreerr.TunnelClosed, "tunnel is not running")
	}
	return r.t, nil
}

func (r *runner) Select(key string) error {
	t, err := r.tunnel()
	if err != nil {
		return err
	}
	return t.Select(key)
}

func (r *runner) Probe(ctx context.Context, key string) error {
	t, err := r.tunnel()
	if err != nil {
		return err
	}
	timeout := 10 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
	}
	res, err := t.Probe(ctx, key, r.probeURL, timeout)
	if err != nil {
		return err
	}
	r.log.Log(engine.LevelInfo, fmt.Sprintf("probe %s: HTTP %d in %d ms (warm-up %d ms)", key, res.Status, res.Millis, res.WarmupMillis))
	// Вход ответил — этого мало: замер набирает выход движка напрямую, мимо TUN, маршрутов и DNS системы. «Подключено»
	// — только если и программы пользователя ходят через TUN (полевой отчёт 0.9.2, 03.11.2026: «подключено», а трафик
	// компьютера в туннель не шёл). Срок — остаток срока замера (probe_timeout автомата: оба шага в нём).
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
	}
	sys, err := tunnel.SystemProbe(ctx, r.probeURL, netip.AddrPortFrom(tunnel.TunDNS, 53), timeout)
	if err != nil {
		r.log.Log(engine.LevelError, fmt.Sprintf("system path %s: programs do not reach the internet through the tun "+
			"(dns of the adapter %d ms, http %d ms): %s; the variant does not count as connected", key, sys.DNSMillis, sys.HTTPMillis,
			redact.Line(err.Error())))
		return err
	}
	r.log.Log(engine.LevelInfo, fmt.Sprintf("system path %s: dns of the tun adapter in %d ms, HTTP %d through the system routes in %d ms",
		key, sys.DNSMillis, sys.Status, sys.HTTPMillis))
	return nil
}

func (r *runner) Stop(hold bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	if r.t != nil {
		if err := r.t.Close(); err != nil {
			r.log.Log(engine.LevelWarn, "tunnel stopped with errors: "+redact.Line(err.Error()))
		}
		r.t = nil
	}
	if r.fw == nil {
		return nil
	}
	if hold {
		h := r.rules
		h.TunLUID, h.Nodes, h.ServiceAnywhere = 0, nil, false
		if err := r.apply(h, "holding (no tunnel)"); err != nil {
			errs = append(errs, err)
		}
		r.rules = h
	} else if err := r.fw.Remove(); err != nil {
		r.log.Log(engine.LevelError, "kill switch is not removed: "+redact.Line(err.Error()))
		errs = append(errs, &service.CodeError{Code: service.CodeKillSwitchFailed, Message: redact.Line(err.Error())})
	} else {
		r.log.Log(engine.LevelInfo, "kill switch removed")
		r.rules = firewall.Rules{}
	}
	return errors.Join(errs...)
}

func (r *runner) Leftover() (bool, error) {
	if r.fw == nil {
		return false, r.fwErr
	}
	installed, n, err := r.fw.State()
	if installed || n > 0 {
		r.log.Log(engine.LevelWarn, fmt.Sprintf("kill switch of a previous run found: %d wfp filter(s)", n))
	}
	return installed || n > 0, err
}

func (r *runner) NetworkUp() bool {
	if r.mon == nil {
		return false
	}
	_, ok := r.mon.Default()
	return ok
}

// RestartNeeded — после смены сети: IPv6 мимо туннеля проверяется заново (tunnel.Tunnel.CheckDirectIPv6). Шлюз IPv6 от
// итога меняется — туннель нужно поднять заново: правила шлюза — часть конфига sing-box, а перезапуск через автомат
// (Stop с удержанием и Start) ставит и kill switch заново по новому адаптеру Wintun. Проверка не удалась (туннель уже
// закрыт) — строка в журнале и тоже перезапуск: не молча на старых правилах.
func (r *runner) RestartNeeded(ctx context.Context) string {
	r.mu.Lock()
	t := r.t
	r.mu.Unlock()
	if t == nil {
		return ""
	}
	changed, err := t.CheckDirectIPv6(ctx)
	if err != nil {
		r.log.Log(engine.LevelWarn, "network changed: ipv6 outside the tunnel is not checked: "+redact.Line(err.Error()))
		return "ipv6 outside the tunnel is not checked (" + coreerr.Code(err) + ")"
	}
	if changed {
		return "ipv6 outside the tunnel changed, the ipv6 gate of the tunnel with it"
	}
	return ""
}

// shutdown — служба останавливается: туннель закрывается, kill switch не снимается (пользователь VPN не отключал —
// фильтры держат до возвращения службы, docs/08).
func (r *runner) shutdown() {
	r.mu.Lock()
	t := r.t
	r.t = nil
	on := len(r.rules.Nodes) > 0 || r.rules.TunLUID != 0
	r.mu.Unlock()
	if t != nil {
		if err := t.Close(); err != nil {
			r.log.Log(engine.LevelWarn, "tunnel stopped with errors: "+redact.Line(err.Error()))
		}
	}
	if on {
		r.log.Log(engine.LevelWarn, "service stopping with the vpn connected: the kill switch keeps blocking until the service connects again or the user disconnects")
	}
	if r.fw != nil {
		if err := r.fw.Close(); err != nil {
			r.log.Log(engine.LevelWarn, "wfp session close: "+redact.Line(err.Error()))
		}
	}
	if r.mon != nil {
		if err := r.mon.Close(); err != nil {
			r.log.Log(engine.LevelWarn, "network monitor close: "+redact.Line(err.Error()))
		}
	}
}

// RemoveKillSwitch — снять kill switch службы (удаление службы, uninstall): фильтры, sublayer, provider.
func RemoveKillSwitch() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	fw, err := firewall.Open(exe)
	if err != nil {
		return err
	}
	return errors.Join(fw.Remove(), fw.Close())
}
