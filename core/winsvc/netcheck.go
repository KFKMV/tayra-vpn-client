package winsvc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Проверка сети мимо туннеля (docs/08-windows-architecture.md, «Проверка сети без VPN»; полевой отчёт 07.11.2026: после
// перезагрузки, без VPN и без нашего kill switch, ни интерфейс, ни служба не доходили ни до чего ~100 с, пока
// пользователь не нажал «Подключить»; DNS и ping работали, TCP 443 — нет: так выглядит kill switch другого VPN, NordVPN,
// который фильтрами WFP закрывает TCP чужих программ, пока сам не подключён). Пока VPN не подключён и kill switch службы
// не стоит, служба коротко проверяет сеть сама и пишет итог в журнал, а интерфейс по полю direct_net состояния объясняет
// пользователю, почему панель недоступна.
//
// Что проверяется (каждое — со своим сроком, вся проверка — не дольше DirectCheckTimeout):
//   - маршрут по умолчанию мимо TUN (монитор сети, winnet.Monitor);
//   - имя хоста через DNS системы (net.DefaultResolver: на Windows — служба DNS-клиента, как у любой программы);
//   - TCP-соединение на порт 443 (без TLS и без данных) к хосту ленты устройства (адрес от device.set) и к хосту замера
//     (service.Config.ProbeURL, www.gstatic.com — к нему служба и так ходит замером): новых сторонних адресов проверка не
//     добавляет;
//   - ICMP echo к адресу хоста замера (IcmpSendEcho, только для журнала: на итог не влияет);
//   - не «ok» — provider WFP других программ с фильтрами блокировки на ALE connect (firewall.ForeignConnectBlocks):
//     только имена.
//
// Имён хостов и адресов в журнале и в состоянии нет: хосты названы ролью («feed host», «probe host»), ошибки — видом
// (timeout, refused, denied…).

// Итоги проверки (DirectNet.Result; contract/ipc, поле direct_net).
const (
	// DirectOK — DNS и TCP 443 до хоста ленты (или, без адреса ленты, до хоста замера) работают.
	DirectOK = "ok"
	// DirectNoNetwork — маршрута по умолчанию мимо TUN нет: сети нет вовсе.
	DirectNoNetwork = "no_network"
	// DirectDNSFailed — маршрут есть, а ни одно имя не разрешилось через DNS системы.
	DirectDNSFailed = "dns_failed"
	// DirectTCPBlocked — маршрут и DNS в порядке, а TCP 443 не открылся ни к одному хосту (отказ или срок): соединения
	// блокирует фильтр на компьютере (kill switch другого VPN, межсетевой экран) или сеть перед ним.
	DirectTCPBlocked = "tcp_blocked"
	// DirectFeedUnreachable — хост замера отвечает, а хост ленты — нет (DNS или TCP): сеть работает, недоступен сервис
	// (блокировка в сети, docs/07, «Резервные адреса»).
	DirectFeedUnreachable = "feed_unreachable"
)

// DirectResults — значения DirectNet.Result (сверка со схемой канала, contract/ipc).
var DirectResults = []string{DirectOK, DirectNoNetwork, DirectDNSFailed, DirectTCPBlocked, DirectFeedUnreachable}

// Сроки и пределы проверки (docs/07-configuration.md, «Служба Windows»): постоянные сборки, в журнал — при запуске
// (DirectCheckLogLine).
const (
	// DirectCheckDelay — пауза после повода (запуск службы, смена сети, отключение VPN) до проверки: Windows поднимает
	// интерфейс и маршруты не сразу, а подключение по «Подключить» или при включении компьютера успевает начаться (тогда
	// проверки нет). Повод во время паузы откладывает проверку заново.
	DirectCheckDelay = 2 * time.Second
	// DirectDNSTimeout — срок разрешения одного имени.
	DirectDNSTimeout = 3 * time.Second
	// DirectTCPTimeout — срок одного TCP-соединения: локальный фильтр отказывает сразу или молча отбрасывает пакеты
	// (тогда — срок); 3 с хватает и медленной мобильной сети.
	DirectTCPTimeout = 3 * time.Second
	// DirectPingTimeout — срок ICMP echo.
	DirectPingTimeout = 2 * time.Second
	// DirectCheckTimeout — предел всей проверки (DNS и TCP двух хостов, ICMP, список фильтров WFP).
	DirectCheckTimeout = 15 * time.Second
	// DirectRecheck — повтор, пока итог не «ok» и VPN не подключён: фильтр другой программы снимается без смены сети
	// (её VPN подключился, программу закрыли), и интерфейс должен увидеть это сам. Строка журнала — когда итог
	// меняется; тот же итог — строка debug.
	DirectRecheck = time.Minute
	// DirectMaxBlockers — сколько имён provider других программ идёт в состояние (в журнал — все).
	DirectMaxBlockers = 5
	// DirectTCPPort — порт TCP проверки: HTTPS, как у панели и подписок.
	DirectTCPPort = 443
)

// DirectCheckLogLine — параметры проверки для журнала при запуске службы.
func DirectCheckLogLine() string {
	return fmt.Sprintf("direct network check defaults: delay=%s dns_timeout=%s tcp_timeout=%s tcp_port=%d ping_timeout=%s "+
		"total=%s recheck=%s (while the vpn is off and not ok) max_blockers=%d", DirectCheckDelay, DirectDNSTimeout,
		DirectTCPTimeout, DirectTCPPort, DirectPingTimeout, DirectCheckTimeout, DirectRecheck, DirectMaxBlockers)
}

// DirectNet — итог последней проверки сети мимо туннеля (поле direct_net состояния службы). Нет поля — проверки с
// запуска службы не было или VPN с тех пор подключался (итог устарел).
type DirectNet struct {
	// Result — DirectResults.
	Result string `json:"result"`
	// AtMillis — когда проверка закончилась, мс эпохи.
	AtMillis int64 `json:"at_ms"`
	// Blockers — имена provider WFP других программ с фильтрами блокировки на ALE connect (например, «NordVPN»), до
	// DirectMaxBlockers; пусто — таких нет или список не читался (причина — в журнале службы). Только имена.
	Blockers []string `json:"blockers"`
}

// DirectTarget — хост проверки: Role — как он назван в журнале (имени хоста там нет), Host и Port — куда соединяться.
type DirectTarget struct {
	Role string
	Host string
	Port int
}

// Роли хостов (DirectTarget.Role).
const (
	RoleFeedHost  = "feed host"
	RoleProbeHost = "probe host"
)

// DirectTargets — хосты проверки: хост ленты устройства (feedHost — service.Machine.FeedHost; адреса ленты нет — без
// него, другой отказ — строка журнала) и хост замера probeURL на порт DirectTCPPort (адрес замера не разобрался — без
// него, строка журнала).
func DirectTargets(feedHost func() (string, int, error), probeURL string, log engine.Logger) []DirectTarget {
	var out []DirectTarget
	host, port, err := feedHost()
	switch {
	case err == nil:
		out = append(out, DirectTarget{Role: RoleFeedHost, Host: host, Port: port})
	case service.Code(err) == service.CodeFeedSourceMissing:
		// Устройства у службы нет (не было device.set): проверяется только хост замера, это видно по строке итога.
	default:
		log.Log(engine.LevelWarn, "direct network check: the feed host is not checked: "+redact.Line(err.Error()))
	}
	u, err := url.Parse(probeURL)
	if err != nil || u.Hostname() == "" {
		log.Log(engine.LevelWarn, "direct network check: the probe host is not checked: the probe url has no host")
		return out
	}
	return append(out, DirectTarget{Role: RoleProbeHost, Host: u.Hostname(), Port: DirectTCPPort})
}

// errNotAvailable — шага нет на этой платформе (ICMP и WFP — только Windows): в журнал — «not checked».
var errNotAvailable = errors.New("not available on this platform")

// DirectProbes — шаги проверки (Windows — netcheck_windows.go; тесты — заглушка).
type DirectProbes interface {
	// Route — интерфейс маршрута по умолчанию мимо TUN (имя — для журнала) и есть ли он.
	Route() (string, bool)
	Lookup(ctx context.Context, host string) ([]netip.Addr, error)
	Dial(ctx context.Context, addr netip.AddrPort) error
	// Ping — ICMP echo; errNotAvailable — нет на платформе.
	Ping(ctx context.Context, addr netip.Addr) error
	// Blockers — provider других программ с фильтрами блокировки на ALE connect: имя и число фильтров.
	Blockers() ([]Blocker, error)
}

// Blocker — provider WFP другой программы (firewall.Blocker без зависимости от Windows).
type Blocker struct {
	Name    string
	Filters int
}

// targetResult — шаги одного хоста.
type targetResult struct {
	role    string
	dnsErr  error
	dnsTime time.Duration
	addr    netip.Addr
	tcpErr  error
	tcpTime time.Duration
	tcpKind string
}

func (t targetResult) resolved() bool { return t.dnsErr == nil }
func (t targetResult) reached() bool  { return t.dnsErr == nil && t.tcpErr == nil }

// classifyDirect — итог по шагам: маршрута нет — no_network; ни одно имя не разрешилось — dns_failed; ни один
// разрешённый хост не открыл TCP — tcp_blocked; хост замера отвечает, а хост ленты — нет — feed_unreachable; иначе — ok
// (хост ленты отвечает: до сервиса дойти можно, даже если хост замера в этой сети закрыт).
func classifyDirect(route bool, targets []targetResult) string {
	if !route {
		return DirectNoNetwork
	}
	if !slices.ContainsFunc(targets, targetResult.resolved) {
		return DirectDNSFailed
	}
	if !slices.ContainsFunc(targets, targetResult.reached) {
		return DirectTCPBlocked
	}
	for _, t := range targets {
		if t.role == RoleFeedHost && !t.reached() {
			return DirectFeedUnreachable
		}
	}
	return DirectOK
}

// tcpKind — вид ошибки соединения без адресов: timeout, refused, denied (отказ локального фильтра: WSAEACCES), reset,
// unreachable, canceled или other (errno_*: свои коды у Windows и Unix).
func tcpKind(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), isNetTimeout(err):
		return "timeout"
	case isAnyErr(err, deniedErrnos):
		return "denied"
	case isAnyErr(err, refusedErrnos):
		return "refused"
	case isAnyErr(err, resetErrnos), errors.Is(err, io.EOF):
		return "reset"
	case isAnyErr(err, unreachableErrnos):
		return "unreachable"
	}
	return "other"
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isAnyErr(err error, targets []error) bool {
	return slices.ContainsFunc(targets, func(t error) bool { return errors.Is(err, t) })
}

// DirectChecker — проверка сети мимо туннеля по поводам: запуск службы (Trigger), смена сети (Trigger), переход VPN в
// «не подключено» (Observe) и повтор DirectRecheck, пока итог не «ok». Не идёт, пока VPN подключается, подключён или
// держит kill switch (directIdle): идущая проверка тогда отменяется, её итог отбрасывается, а прежний итог убирается из
// состояния (он устарел).
type DirectChecker struct {
	log     engine.Logger
	probes  DirectProbes
	targets func() []DirectTarget
	status  func() service.Status
	// announce — итог сменился: служба публикует состояние заново (событие status). Вызывается без c.mu.
	announce func()
	now      func() time.Time
	delay    time.Duration
	recheck  time.Duration

	mu       sync.Mutex
	result   *DirectNet
	lastLine string
	idle     bool
	timer    *time.Timer
	cancel   context.CancelFunc
	gen      uint64
	closed   bool
	wg       sync.WaitGroup
}

// DirectCheckerOptions — части проверки. Delay и Recheck — 0: DirectCheckDelay и DirectRecheck (тесты ставят свои).
type DirectCheckerOptions struct {
	Log    engine.Logger
	Probes DirectProbes
	// Targets — хосты проверки сейчас: хост ленты устройства (если есть) и хост замера.
	Targets func() []DirectTarget
	// Status — состояние VPN (service.Machine.Status).
	Status   func() service.Status
	Announce func()
	Delay    time.Duration
	Recheck  time.Duration
}

// NewDirectChecker — проверка; до Trigger или Observe ничего не делает. Состояние VPN сейчас (Status) — исходное для
// Observe: kill switch, поставленный до проверки (HoldAtBoot), уже виден.
//
// Методы *DirectChecker можно звать и у nil (службы без монитора сети: проверки нет, строка об этом — при запуске).
func NewDirectChecker(o DirectCheckerOptions) *DirectChecker {
	c := &DirectChecker{log: o.Log, probes: o.Probes, targets: o.Targets, status: o.Status, announce: o.Announce,
		now: time.Now, delay: o.Delay, recheck: o.Recheck, idle: directIdle(o.Status())}
	if c.delay <= 0 {
		c.delay = DirectCheckDelay
	}
	if c.recheck <= 0 {
		c.recheck = DirectRecheck
	}
	return c
}

// Result — итог последней проверки для состояния службы; nil — нет итога (см. DirectNet). Копия: состояние кодируется
// без блокировки проверки.
func (c *DirectChecker) Result() *DirectNet {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.result == nil {
		return nil
	}
	r := *c.result
	r.Blockers = slices.Clone(r.Blockers)
	return &r
}

// directIdle — VPN не подключён и kill switch службы не стоит: только тогда сеть мимо туннеля — обычная сеть
// компьютера. При «держать» (holding) проверять нечего: интернет закрывают свои фильтры службы.
func directIdle(st service.Status) bool {
	return (st.State == service.StateDisconnected || st.State == service.StateFailed) && st.KillSwitch == service.KillSwitchOff
}

// Observe — новое состояние VPN (слушатель автомата, до публикации события status). Переход в «не подключено» —
// проверка после паузы; уход из него — отмена идущей проверки и итог убирается (событие status с этим состоянием
// публикует служба сразу после).
func (c *DirectChecker) Observe(st service.Status) {
	if c == nil {
		return
	}
	idle := directIdle(st)
	c.mu.Lock()
	was := c.idle
	c.idle = idle
	if !idle {
		c.stopLocked()
		if c.result != nil {
			c.result = nil
			c.lastLine = ""
			c.log.Log(engine.LevelDebug, "direct network check: result cleared, the vpn is "+st.State+
				" (kill switch "+st.KillSwitch+")")
		}
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	if !was {
		c.Trigger("the vpn is " + st.State)
	}
}

// Trigger — проверка через паузу (DirectCheckDelay) по поводу why; повод во время паузы или идущей проверки — пауза
// заново, идущая проверка отменяется (сеть сменилась — её итог устарел).
func (c *DirectChecker) Trigger(why string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if !c.idle {
		// VPN подключается, подключён или kill switch держит: проверки нет, повод — только строкой debug (после
		// отключения проверку запустит Observe).
		c.log.Log(engine.LevelDebug, "direct network check ("+why+"): not run while the vpn is on")
		return
	}
	c.stopLocked()
	gen := c.gen
	c.timer = time.AfterFunc(c.delay, func() { c.fire(gen, why) })
}

// stopLocked — отменить паузу и идущую проверку (под c.mu): их итог не будет принят (номер gen сменился).
func (c *DirectChecker) stopLocked() {
	c.gen++
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.cancel != nil {
		c.cancel()
		c.cancel = nil
	}
}

// Close — остановить проверку и дождаться её конца (остановка службы).
func (c *DirectChecker) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.stopLocked()
	c.mu.Unlock()
	c.wg.Wait()
}

func (c *DirectChecker) fire(gen uint64, why string) {
	c.mu.Lock()
	if c.closed || gen != c.gen {
		c.mu.Unlock()
		return
	}
	c.timer = nil
	st := c.status()
	if !directIdle(st) {
		c.mu.Unlock()
		c.log.Log(engine.LevelInfo, fmt.Sprintf("direct network check (%s): not run, the vpn is %s (kill switch %s)", why,
			st.State, st.KillSwitch))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), DirectCheckTimeout)
	c.cancel = cancel
	c.wg.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.wg.Done()
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				c.log.Log(engine.LevelError, "direct network check: panic: "+redact.Line(fmt.Sprint(r)))
			}
		}()
		res, line := c.run(ctx)
		c.accept(gen, why, res, line)
	}()
}

// accept — итог проверки gen: отменённая (VPN начал подключаться, новый повод) отбрасывается со строкой debug.
func (c *DirectChecker) accept(gen uint64, why string, res DirectNet, line string) {
	c.mu.Lock()
	if c.closed || gen != c.gen {
		c.mu.Unlock()
		c.log.Log(engine.LevelDebug, "direct network check ("+why+"): result dropped, the check was cancelled")
		return
	}
	c.cancel = nil
	changed := c.result == nil || c.result.Result != res.Result || !slices.Equal(c.result.Blockers, res.Blockers)
	sameLine := line == c.lastLine
	c.result = &res
	c.lastLine = line
	if res.Result != DirectOK {
		next := c.gen
		c.timer = time.AfterFunc(c.recheck, func() { c.fire(next, "recheck") })
	}
	c.mu.Unlock()
	level := engine.LevelInfo
	if res.Result != DirectOK {
		level = engine.LevelWarn
	}
	if why == "recheck" && !changed && sameLine {
		level = engine.LevelDebug
	}
	c.log.Log(level, "direct network check ("+why+"): "+line)
	if changed && c.announce != nil {
		c.announce()
	}
}

// run — шаги проверки и строка журнала: «tcp_blocked: route Wi-Fi; feed host: dns ok (12 ms), tcp 443 timeout (3000 ms);
// …». Адресов и имён хостов в строке нет.
func (c *DirectChecker) run(ctx context.Context) (DirectNet, string) {
	routeName, route := c.probes.Route()
	var targets []targetResult
	var parts []string
	if route {
		parts = append(parts, "route "+redact.Line(routeName))
		for _, t := range c.targets() {
			r := c.target(ctx, t)
			targets = append(targets, r)
			parts = append(parts, describeTarget(r, t.Port))
		}
		parts = append(parts, c.ping(ctx, targets))
	} else {
		parts = append(parts, "no default route outside the tunnel")
	}
	res := DirectNet{Result: classifyDirect(route, targets), Blockers: []string{}}
	if res.Result != DirectOK && res.Result != DirectNoNetwork {
		var line string
		res.Blockers, line = c.blockers()
		parts = append(parts, line)
	}
	res.AtMillis = c.now().UnixMilli()
	return res, res.Result + ": " + strings.Join(parts, "; ")
}

func (c *DirectChecker) target(ctx context.Context, t DirectTarget) targetResult {
	r := targetResult{role: t.Role}
	dctx, cancel := context.WithTimeout(ctx, DirectDNSTimeout)
	start := time.Now()
	addrs, err := c.probes.Lookup(dctx, t.Host)
	cancel()
	r.dnsTime = time.Since(start)
	if err == nil && len(addrs) == 0 {
		err = errors.New("no addresses")
	}
	if err != nil {
		r.dnsErr = err
		return r
	}
	// Адрес IPv4, если он есть: у фильтров других VPN правила IPv6 бывают другими, а маршрута IPv6 у сети может не быть.
	r.addr = addrs[0]
	if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }); i >= 0 {
		r.addr = addrs[i].Unmap()
	}
	tctx, cancel := context.WithTimeout(ctx, DirectTCPTimeout)
	start = time.Now()
	r.tcpErr = c.probes.Dial(tctx, netip.AddrPortFrom(r.addr, uint16(t.Port)))
	cancel()
	r.tcpTime = time.Since(start)
	if r.tcpErr != nil {
		r.tcpKind = tcpKind(r.tcpErr)
	}
	return r
}

func describeTarget(r targetResult, port int) string {
	if r.dnsErr != nil {
		kind := "failed"
		if errors.Is(r.dnsErr, context.DeadlineExceeded) || isNetTimeout(r.dnsErr) {
			kind = "timeout"
		}
		var de *net.DNSError
		if errors.As(r.dnsErr, &de) && de.IsNotFound {
			kind = "not found"
		}
		return fmt.Sprintf("%s: dns %s (%d ms)", r.role, kind, r.dnsTime.Milliseconds())
	}
	family := "ipv4"
	if r.addr.Is6() {
		family = "ipv6"
	}
	s := fmt.Sprintf("%s: dns ok (%d ms), tcp %d %s ", r.role, r.dnsTime.Milliseconds(), port, family)
	if r.tcpErr == nil {
		return s + fmt.Sprintf("ok (%d ms)", r.tcpTime.Milliseconds())
	}
	s += fmt.Sprintf("%s (%d ms)", r.tcpKind, r.tcpTime.Milliseconds())
	if r.tcpKind == "other" {
		s += ": " + redact.Line(r.tcpErr.Error())
	}
	return s
}

// ping — ICMP echo к адресу хоста замера (IPv4): только строка журнала.
func (c *DirectChecker) ping(ctx context.Context, targets []targetResult) string {
	i := slices.IndexFunc(targets, func(t targetResult) bool { return t.role == RoleProbeHost && t.resolved() && t.addr.Is4() })
	if i < 0 {
		return "icmp not checked (no ipv4 address of the probe host)"
	}
	pctx, cancel := context.WithTimeout(ctx, DirectPingTimeout)
	defer cancel()
	start := time.Now()
	err := c.probes.Ping(pctx, targets[i].addr)
	ms := time.Since(start).Milliseconds()
	switch {
	case errors.Is(err, errNotAvailable):
		return "icmp not checked (" + err.Error() + ")"
	case err == nil:
		return fmt.Sprintf("icmp to the probe host ok (%d ms)", ms)
	case errors.Is(err, context.DeadlineExceeded), isNetTimeout(err):
		return fmt.Sprintf("icmp to the probe host timeout (%d ms)", ms)
	}
	return fmt.Sprintf("icmp to the probe host failed (%d ms): %s", ms, redact.Line(err.Error()))
}

// blockers — имена provider других программ для состояния (до DirectMaxBlockers) и строка журнала со всеми.
func (c *DirectChecker) blockers() ([]string, string) {
	list, err := c.probes.Blockers()
	if errors.Is(err, errNotAvailable) {
		return []string{}, "wfp block filters of other programs not read (" + err.Error() + ")"
	}
	if err != nil {
		return []string{}, "wfp block filters of other programs not read: " + redact.Line(err.Error())
	}
	if len(list) == 0 {
		return []string{}, "no wfp block filters of other programs at connect"
	}
	names := []string{}
	var all []string
	for _, b := range list {
		name := cleanProviderName(b.Name)
		all = append(all, fmt.Sprintf("%s (%d)", name, b.Filters))
		if len(names) < DirectMaxBlockers && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, "wfp block filters of other programs at connect: " + strings.Join(all, ", ")
}

// cleanProviderName — имя provider для журнала и экрана: одна строка, без адресов (redact.Line), до 64 знаков.
func cleanProviderName(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = redact.Line(s)
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64]) + "…"
	}
	return s
}
