package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/awg"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/engine/xray"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Registry — адаптеры этой сборки: Xray-core, sing-box, amneziawg-go (WireGuard — тот же движок без обфускации,
// docs/02-engines.md). Ошибка — пересечение engine (ошибка программиста, её ловит тест).
func Registry() (*engine.Registry, error) {
	return engine.NewRegistry(xray.Adapter{}, singbox.Adapter{}, awg.Adapter{})
}

// Platform — что туннелю даёт служба Android: protect, журнал и DNS сети телефона вне туннеля.
type Platform interface {
	engine.Protector
	engine.Logger
	// Resolve — адреса имени host через DNS текущей сети телефона, мимо туннеля (Network.getAllByName на Android).
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
}

// ResolveTimeout — сколько ждать адреса имени ноды через DNS сети телефона: при запуске туннеля (все имена ленты —
// одновременно, [resolveAll], так что запуск ждёт не дольше этого срока, а не срок на каждое имя) и в проверке DNS
// блокировок. 5 с — с запасом на медленный DNS мобильной сети (обычный ответ — десятки миллисекунд); не ответило —
// входы этого имени получают node_resolve_failed со строкой в журнале, остальные работают. До 27.10.2026 было 10 с
// на каждое имя по очереди (docs/07-configuration.md, «Параметры службы VPN и ядра»).
const ResolveTimeout = 5 * time.Second

// resolveParallel — сколько имён нод разрешается одновременно при запуске: в ленте их единицы — десяток, так что
// обычно все сразу; предел — чтобы лента с сотней имён не открыла сотню запросов DNS разом.
const resolveParallel = 16

// Options — параметры запуска от службы. Значений по умолчанию здесь нет: каждое значение служба передаёт явно
// (её значения по умолчанию — в docs/07-configuration.md и в журнале службы при запуске).
type Options struct {
	// DNS — резолвер через туннель: «https://1.1.1.1/dns-query» (решение Д8) или «udp://IP:порт».
	DNS string `json:"dns"`
	// Endpoint — ключ входа «нода/id», с которого начинается подключение.
	Endpoint string `json:"endpoint"`
	// WGPrivateKey — приватный ключ пира WireGuard/AmneziaWG устройства (base64); "" — ключа нет, входы WireGuard и
	// AmneziaWG получают статус wg_private_key_missing.
	WGPrivateKey string `json:"wg_private_key"`
	// CacheDir — папка кэша sing-box в данных службы.
	CacheDir string `json:"cache_dir"`
	// Network — сеть телефона под туннелем.
	Network NetworkOptions `json:"network"`
	// LogLevel — уровень журнала движков: warn, info, debug (error — только ошибки).
	LogLevel string `json:"log_level"`
	// OwnPackage — пакет самого приложения (Context.getPackageName): оно всегда в VPN — запросы к API и ленте идут через
	// туннель (docs/07, «Резервные адреса»), и правило «напрямую через Tayra» его не берёт, даже при «только выбранные
	// приложения через VPN» или если его внесли в «мимо VPN» в кабинете.
	OwnPackage string `json:"own_package"`
}

// NetworkOptions — сеть телефона (ConnectivityManager): имя и индекс интерфейса, тип wifi/cellular/ethernet/other.
type NetworkOptions struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	Type  string `json:"type"`
}

func (n NetworkOptions) iface() singbox.NetworkInterface {
	return singbox.NetworkInterface{Name: n.Name, Index: n.Index, Type: n.Type}
}

// Key — ключ входа «нода/id» (без адресов: попадает в журнал и в интерфейс).
func Key(node, id string) string { return node + "/" + id }

// EndpointStatus — вход и его состояние в туннеле. Status "" — вход в туннеле и его можно выбрать, иначе код.
type EndpointStatus struct {
	Key     string `json:"key"`
	Node    string `json:"node"`
	Profile string `json:"profile"`
	Engine  string `json:"engine"`
	Status  string `json:"status"`
}

type entry struct {
	EndpointStatus
	// adapter — адаптер, который запускает вход (Registry.Route); может отличаться от engine ленты (Info.Takes).
	adapter string
	tag     string
	node    nativev1.Node
	ep      nativev1.Endpoint
	out     engine.Outbound
	// server — IP и порт входа, разрешённые при запуске (к ним же идут проверки блокировки, blockcheck.go).
	server netip.AddrPort
}

// Tunnel — работающий туннель.
type Tunnel struct {
	p       Platform
	fd      int
	spec    singbox.Spec
	network singbox.NetworkInterface
	entries []*entry

	mu       sync.Mutex
	box      *singbox.Box
	selected *entry
	closed   bool
}

// ipv6 — несёт ли вход IPv6: нода выпускает по IPv6, у пира WireGuard/AmneziaWG он включён.
func ipv6(e *entry) bool {
	return e.node.ExitIPv6 && (e.ep.Peer == nil || e.ep.Peer.IPv6)
}

// Start — туннель по дескриптору TUN службы fd (план — Plan той же ленты; на Windows fd — 0: TUN создаёт sing-box,
// platformSpec). Каждый вход ленты — со статусом: те, что
// эта сборка может запустить и чей адрес разрешился, попадают в выбор (Select, Probe); остальные — в Status с кодом
// и строкой журнала. Ошибка — выбранного входа нет среди запущенных или sing-box не запустился.
func Start(ctx context.Context, fd int, feed []byte, o Options, p Platform) (*Tunnel, error) {
	if p == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "no platform")
	}
	f, err := nativev1.Parse(feed)
	if err != nil {
		return nil, err
	}
	for _, n := range f.Notices {
		p.Log(engine.LevelWarn, "feed notice: "+n.String())
	}
	if _, err := Plan(f); err != nil {
		return nil, err
	}
	dns, err := singbox.ParseDNS(o.DNS)
	if err != nil {
		return nil, err
	}
	switch o.LogLevel {
	case "error", "warn", "info", "debug":
	default:
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "log level %q", o.LogLevel)
	}
	if o.CacheDir == "" || o.Endpoint == "" || (ownPackageRequired && o.OwnPackage == "") {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "cache dir, endpoint and own package are required")
	}
	reg, err := Registry()
	if err != nil {
		return nil, err
	}
	nets, err := tunnelNets(f)
	if err != nil {
		return nil, err
	}
	t := &Tunnel{p: p, fd: fd, network: o.Network.iface()}
	resolved, resolveErr := resolveAll(ctx, p, startHosts(f, reg))
	// Строки сборки входов — сводкой по типу сообщения (startlog.go): по строке на вход — только на уровне debug.
	sl := newStartLog(p)
	for i, n := range f.Config.Nodes {
		for j, ep := range n.Endpoints {
			e := &entry{EndpointStatus: EndpointStatus{Key: Key(n.Name, ep.Endpoint.ID), Node: n.Name,
				Profile: ep.Profile, Engine: ep.Engine}, node: n, ep: ep}
			t.entries = append(t.entries, e)
			sl.at(e.Key)
			if !f.Usable(i, j) {
				// Замечание разбора: незнакомый движок или профиль — их код от реестра, иначе вход неполный.
				e.Status = coreerr.Code(reg.Check(ep))
				if e.Status == "" {
					e.Status = coreerr.EndpointInvalid
				}
				continue
			}
			if err := reg.Check(ep); err != nil {
				t.fail(sl, e, err)
				continue
			}
			host := ep.Endpoint.Host
			if err := resolveErr[host]; err != nil {
				t.fail(sl, e, err)
				continue
			}
			addr, ok := resolved[host]
			if !ok {
				// Имя без итога — ошибка программиста (startHosts и этот цикл берут входы по одним правилам); не молча.
				t.fail(sl, e, coreerr.New(coreerr.NodeResolveFailed, "node address was not resolved before the start"))
				continue
			}
			a, takeover, _ := reg.Route(ep) //nolint:errcheck // Check выше уже нашёл адаптер этого входа
			e.adapter = a.Info().Name
			if takeover != nil {
				// Вход запускается не тем движком, что назвала лента, — явная замена реестра, с причиной.
				sl.Log(engine.LevelInfo, fmt.Sprintf("tunnel endpoint %s profile=%s engine=%s runs on the %s adapter: %s",
					e.Key, e.Profile, e.Engine, e.adapter, takeover.Reason))
			}
			e.server = netip.AddrPortFrom(addr, uint16(ep.Endpoint.Port))
			out, err := a.NewOutbound(ctx, engine.OutboundConfig{Node: n, Endpoint: ep,
				Server: e.server, PrivateKey: o.WGPrivateKey, Protector: p, Log: sl})
			if err != nil {
				t.fail(sl, e, err)
				continue
			}
			e.out, e.tag = out, singbox.EntryTag(len(t.spec.Entries))
			t.spec.Entries = append(t.spec.Entries, singbox.Entry{Tag: e.tag, Outbound: out})
		}
		for _, u := range n.Unavailable {
			t.entries = append(t.entries, &entry{EndpointStatus: EndpointStatus{Key: Key(n.Name, u.ID), Node: n.Name,
				Profile: u.Profile, Status: u.Reason}})
		}
	}
	for _, e := range t.entries {
		if e.Status != "" {
			sl.at(e.Key)
			sl.Log(engine.LevelWarn, fmt.Sprintf("tunnel endpoint %s profile=%s engine=%s is not available: %s", e.Key, e.Profile, e.Engine, e.Status))
		}
	}
	sl.flush()
	sel := t.find(o.Endpoint)
	if sel == nil || sel.out == nil {
		status := "not in the feed"
		if sel != nil {
			status = sel.Status
		}
		closeErr := t.closeOutbounds()
		return nil, errors.Join(coreerr.New(coreerr.EndpointNotFound, "endpoint %s cannot start: %s", o.Endpoint, status), closeErr)
	}
	t.spec.MTU, t.spec.Inet4, t.spec.Inet6, t.spec.DNS = TunMTU, TunInet4, TunInet6, dns
	t.spec.Routing, t.spec.TunnelNets, t.spec.CacheDir, t.spec.LogLevel = f.Config.Settings.Routing, nets, o.CacheDir, o.LogLevel
	t.spec.Blocked = f.Config.Settings.Routing.Apps.BlockedApps()
	t.spec.Direct, t.spec.LANBypass = directApps(f.Config.Settings.Routing.Apps, o.OwnPackage), f.Config.Settings.LANBypass
	if err := platformSpec(&t.spec, f, p); err != nil {
		closeErr := t.closeOutbounds()
		return nil, errors.Join(err, closeErr)
	}
	// IPv6 мимо туннеля — до сборки конфига: от него зависят правила шлюза IPv6 (singbox.IPv6Gate).
	direct6, why6 := probeDirectIPv6(ctx, p)
	t.spec.DirectIPv6 = direct6
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.startBox(ctx, sel); err != nil {
		closeErr := t.closeOutbounds()
		return nil, errors.Join(err, closeErr)
	}
	p.Log(engine.LevelInfo, fmt.Sprintf("tunnel started: endpoints=%d selected=%s profile=%s engine=%s adapter=%s ipv6=%t direct_aaaa=%s ipv6_outside=%t ipv6_gate=%s dns=%s blocked_apps=%d through_tayra=%s",
		len(t.spec.Entries), sel.Key, sel.Profile, sel.Engine, sel.adapter, t.spec.IPv6, singbox.DirectAAAA(t.spec),
		t.spec.DirectIPv6, singbox.IPv6Gate(t.spec), dns.Type, len(t.spec.Blocked), throughTayra(t.spec.Direct)))
	p.Log(engine.LevelInfo, "tunnel start: "+directIPv6Line(t.spec, why6))
	return t, nil
}

func (t *Tunnel) fail(log engine.Logger, e *entry, err error) {
	code := coreerr.Code(err)
	if code == "" {
		code = coreerr.EngineStartFailed
	}
	e.Status = code
	log.Log(engine.LevelWarn, fmt.Sprintf("tunnel endpoint %s: %s", e.Key, redact.Line(err.Error())))
}

// startHosts — имена (не IP) входов, которые эта сборка может запустить, без повторов, в порядке ленты: их адреса
// нужны конфигурации sing-box до запуска.
func startHosts(f nativev1.Feed, reg *engine.Registry) []string {
	var hosts []string
	seen := map[string]bool{}
	for i, n := range f.Config.Nodes {
		for j, ep := range n.Endpoints {
			if !f.Usable(i, j) || reg.Check(ep) != nil {
				continue
			}
			h := ep.Endpoint.Host
			if seen[h] {
				continue
			}
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// resolveAll — адреса всех [hosts] одновременно (не больше [resolveParallel] сразу), каждое — не дольше
// [ResolveTimeout]: запуск ждёт самое медленное имя, а не сумму. IP-адреса ленты разрешения не требуют. В журнал —
// строка до (сколько имён и срок) и после (сколько разрешилось, сколько нет и за сколько): ожидание DNS видно, а не
// молчит (правила проекта, «ничего не происходит молча»). Адреса и имена в журнал не пишутся.
func resolveAll(ctx context.Context, p Platform, hosts []string) (map[string]netip.Addr, map[string]error) {
	resolved := map[string]netip.Addr{}
	failed := map[string]error{}
	var names []string
	for _, h := range hosts {
		if ip, err := netip.ParseAddr(h); err == nil {
			resolved[h] = ip.Unmap()
			continue
		}
		names = append(names, h)
	}
	if len(names) == 0 {
		return resolved, failed
	}
	p.Log(engine.LevelInfo, fmt.Sprintf("tunnel start: resolving %d node name(s) at once through the phone network dns (up to %v)",
		len(names), ResolveTimeout))
	start := time.Now()
	type answer struct {
		host string
		addr netip.Addr
		err  error
	}
	out := make(chan answer, len(names))
	sem := make(chan struct{}, resolveParallel)
	for _, h := range names {
		go func(h string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			a, err := resolve(ctx, p, h)
			out <- answer{h, a, err}
		}(h)
	}
	for range names {
		a := <-out
		if a.err != nil {
			failed[a.host] = a.err
		} else {
			resolved[a.host] = a.addr
		}
	}
	level := engine.LevelInfo
	if len(failed) > 0 {
		level = engine.LevelWarn
	}
	p.Log(level, fmt.Sprintf("tunnel start: %d of %d node name(s) resolved in %d ms (%d not resolved: their endpoints get node_resolve_failed)",
		len(names)-len(failed), len(names), time.Since(start).Milliseconds(), len(failed)))
	return resolved, failed
}

func resolve(ctx context.Context, p Platform, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	ctx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	defer cancel()
	addrs, err := p.Resolve(ctx, host)
	if err != nil {
		return netip.Addr{}, coreerr.Wrap(coreerr.NodeResolveFailed, errors.New(redact.Line(err.Error())), "resolve node address")
	}
	// Первый адрес IPv4; нет его — первый IPv6 (сеть телефона только с IPv6). Порядок явный: так соединение с нодой
	// не зависит от того, в каком порядке DNS сети отдал записи.
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return a.Unmap(), nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0], nil
	}
	return netip.Addr{}, coreerr.New(coreerr.NodeResolveFailed, "node address has no A or AAAA records")
}

func (t *Tunnel) find(key string) *entry {
	for _, e := range t.entries {
		if e.Key == key {
			return e
		}
	}
	return nil
}

// directApps — приложения «напрямую через Tayra» для ядра (appsRoute) без своего пакета own: при bypass он убран из
// списка, при only — среди исключений (идёт через VPN).
func directApps(a nativev1.Apps, own string) singbox.DirectApps {
	_, _, d := appsRoute(a)
	if d.Others {
		d.Except = union(d.Except, []string{own})
	} else {
		d.Packages = minus(d.Packages, []string{own})
	}
	return d
}

// throughTayra — приложения «напрямую через Tayra» для журнала: число, «others» (все, кроме выбранных через VPN) или 0.
// Пакеты не пишутся: это данные пользователя.
func throughTayra(d singbox.DirectApps) string {
	if d.Others {
		return "others"
	}
	return strconv.Itoa(len(d.Packages))
}

// startBox — sing-box с выбранным входом sel (под t.mu).
func (t *Tunnel) startBox(ctx context.Context, sel *entry) error {
	t.spec.Selected, t.spec.IPv6 = sel.tag, ipv6(sel)
	// Владелец соединения — у платформы службы (OwnerFinder); нужен при «Без интернета» и приложениях «напрямую через
	// Tayra», им же — DNS сети телефона (Platform.Resolve) (singbox.Start).
	owner, _ := t.p.(engine.OwnerFinder)
	b, err := singbox.Start(ctx, singbox.StartOptions{Spec: t.spec, TunFD: t.fd, Network: t.network, Protector: t.p, Log: t.p,
		Owner: owner, NetworkDNS: t.p})
	if err != nil {
		return err
	}
	t.box, t.selected = b, sel
	return nil
}

// Select — сменить вход. TUN не закрывается: если IPv6 у нового входа такой же, меняется только выбор sing-box;
// иначе sing-box перезапускается на той же копии TUN (правила IPv6 — часть его конфига), и пакеты на это время ждут
// в очереди TUN или отбрасываются — маршруты системы ведут в TUN, мимо туннеля они не уходят.
func (t *Tunnel) Select(key string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return coreerr.New(coreerr.TunnelClosed, "tunnel is closed")
	}
	e := t.find(key)
	if e == nil || e.out == nil {
		return coreerr.New(coreerr.EndpointNotFound, "endpoint %s is not in the tunnel", key)
	}
	from := t.selected
	if t.box != nil && ipv6(e) == t.spec.IPv6 {
		if err := t.box.Select(e.tag); err != nil {
			return err
		}
		t.selected = e
	} else {
		if err := t.restartBox(context.Background(), e); err != nil {
			// Старый выбор не возвращается молча: туннель без sing-box — ошибка, служба переходит в отказ.
			return err
		}
	}
	t.p.Log(engine.LevelInfo, fmt.Sprintf("tunnel endpoint switched: %s -> %s profile=%s engine=%s adapter=%s ipv6=%t direct_aaaa=%s ipv6_gate=%s",
		from.Key, e.Key, e.Profile, e.Engine, e.adapter, t.spec.IPv6, singbox.DirectAAAA(t.spec), singbox.IPv6Gate(t.spec)))
	return nil
}

// ProbeResult — итог замера.
type ProbeResult struct {
	// Millis — от начала запроса до заголовков ответа — второго запроса, после подготовки (первого запроса): время
	// подъёма входа в замер не входит ни у кого, иначе «Авто» сравнивал бы рукопожатие AmneziaWG или подъём соединения
	// с нодой у одних входов с готовым соединением у других (текущего).
	Millis int64 `json:"millis"`
	// WarmupMillis — первый запрос (подготовка: подъём устройства AmneziaWG, соединение с нодой); 0 — подготовки не было.
	WarmupMillis int64 `json:"warmup_millis,omitempty"`
	Status       int   `json:"status"`
	// Bytes — сколько байт тела прочитано (тело читается целиком: так проверяется и передача данных).
	Bytes int64 `json:"bytes"`
}

// Probe — замер входа key реальным HTTP-запросом через него (мимо выбора и правил маршрута), как замер панели
// (XrayProbeURL). Удача — ответ 2xx; иначе probe_failed с причиной.
func (t *Tunnel) Probe(ctx context.Context, key, rawURL string, timeout time.Duration) (ProbeResult, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ProbeResult{}, coreerr.New(coreerr.TunnelOptionsInvalid, "probe url must be http(s)://host/…")
	}
	if timeout <= 0 {
		return ProbeResult{}, coreerr.New(coreerr.TunnelOptionsInvalid, "probe timeout %v", timeout)
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ProbeResult{}, coreerr.New(coreerr.TunnelClosed, "tunnel is closed")
	}
	e := t.find(key)
	b := t.box
	t.mu.Unlock()
	if b == nil {
		return ProbeResult{}, coreerr.New(coreerr.EngineStartFailed, "sing-box is not running (last restart failed)")
	}
	if e == nil || e.out == nil {
		return ProbeResult{}, coreerr.New(coreerr.EndpointNotFound, "endpoint %s is not in the tunnel", key)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return b.Dial(ctx, e.tag, addr) }}
	defer tr.CloseIdleConnections()
	// Подготовка — у каждого входа, а не только у AmneziaWG (подъём устройства и рукопожатие при первом соединении;
	// полевой отчёт 26.10.2026: «5725 мс» против 230–330 мс): замер сравнивает входы в одном состоянии.
	// Без неё текущий вариант, через который уже идёт трафик, мерился «тёплым» (у XHTTP — готовое соединение xmux с
	// нодой, у Hysteria2 и TUIC — готовое соединение QUIC), а остальные — «холодными», с подъёмом соединения с нодой,
	// и «Авто» видел преимущество текущего, которого нет (полевой отчёт 0.1.5, 27.10.2026: «Авто» держался за VLESS
	// XHTTP). Второй запрос у всех — новое соединение с адресом замера через готовый вход: столько стоит каждое новое
	// соединение приложений. docs/07-configuration.md, «Подбор «Авто»», «Замер».
	return measure(ctx, tr, key, rawURL, true)
}

// measure — замер запросом через rt. warm — сначала запрос подготовки (его время — WarmupMillis, он тоже должен
// ответить 2xx), затем замеряемый запрос.
func measure(ctx context.Context, rt http.RoundTripper, key, rawURL string, warm bool) (ProbeResult, error) {
	var warmup int64
	if warm {
		w, err := roundTrip(ctx, rt, key+" (warm-up)", rawURL)
		if err != nil {
			return ProbeResult{}, err
		}
		warmup = w.Millis
	}
	r, err := roundTrip(ctx, rt, key, rawURL)
	r.WarmupMillis = warmup
	return r, err
}

func roundTrip(ctx context.Context, rt http.RoundTripper, key, rawURL string) (ProbeResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return ProbeResult{}, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "probe request")
	}
	start := time.Now()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return ProbeResult{}, coreerr.Wrap(coreerr.ProbeFailed, errors.New(redact.Line(err.Error())), "probe %s", key)
	}
	defer resp.Body.Close() //nolint:errcheck // тело уже прочитано или замер уже провален; ошибка закрытия ничего не меняет
	r := ProbeResult{Millis: time.Since(start).Milliseconds(), Status: resp.StatusCode}
	r.Bytes, err = io.Copy(io.Discard, resp.Body)
	if err != nil {
		return r, coreerr.Wrap(coreerr.ProbeFailed, errors.New(redact.Line(err.Error())), "probe %s: read body", key)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return r, coreerr.New(coreerr.ProbeFailed, "probe %s: HTTP status %s", key, strconv.Itoa(resp.StatusCode))
	}
	return r, nil
}

// Servers — адреса входов, запущенных в туннеле (разрешённые при запуске), без повторов: к ним и только к ним kill switch
// службы Windows пускает её сокеты мимо TUN (core/winsvc/firewall). Наружу (журнал, интерфейс) не отдаются.
func (t *Tunnel) Servers() []netip.AddrPort {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []netip.AddrPort
	for _, e := range t.entries {
		if e.out != nil && e.server.IsValid() && !slices.Contains(out, e.server) {
			out = append(out, e.server)
		}
	}
	return out
}

// Status — состояние туннеля без адресов, ключей и UUID.
type Status struct {
	Selected  string           `json:"selected"`
	IPv6      bool             `json:"ipv6"`
	Endpoints []EndpointStatus `json:"endpoints"`
}

// Status — текущее состояние.
func (t *Tunnel) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := Status{Selected: t.selected.Key, IPv6: t.spec.IPv6, Endpoints: []EndpointStatus{}}
	for _, e := range t.entries {
		s.Endpoints = append(s.Endpoints, e.EndpointStatus)
	}
	return s
}

// SetNetwork — сеть телефона сменилась (Ф1-1). Затем — проверка IPv6 новой сети мимо туннеля (CheckDirectIPv6): если
// от неё меняется шлюз IPv6, sing-box перезапускается на той же копии TUN (как Select при смене IPv6 входа), строка в
// журнале. Перезапуск не удался — ошибка: служба Android тогда поднимает ядро заново на новой сети (replaceTunnel).
func (t *Tunnel) SetNetwork(n NetworkOptions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return coreerr.New(coreerr.TunnelClosed, "tunnel is closed")
	}
	if t.box == nil {
		return coreerr.New(coreerr.EngineStartFailed, "sing-box is not running (last restart failed)")
	}
	if err := t.box.SetNetwork(n.iface()); err != nil {
		return err
	}
	t.network = n.iface()
	if !t.checkDirectIPv6(context.Background(), "network changed") {
		return nil
	}
	t.p.Log(engine.LevelInfo, fmt.Sprintf("network changed: the ipv6 gate is now %s: sing-box restarts on the same tun "+
		"with the new rules", singbox.IPv6Gate(t.spec)))
	return t.restartBox(context.Background(), t.selected)
}

// Close — остановить sing-box и движки. TUN (дескриптор службы) закрывает служба.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	var errs []error
	if t.box != nil {
		errs = append(errs, t.box.Close())
	}
	errs = append(errs, t.closeOutbounds())
	err := errors.Join(errs...)
	if err != nil {
		t.p.Log(engine.LevelWarn, "tunnel stopped with errors: "+redact.Line(err.Error()))
	} else {
		t.p.Log(engine.LevelInfo, "tunnel stopped")
	}
	return err
}

func (t *Tunnel) closeOutbounds() error {
	var errs []error
	for _, e := range t.entries {
		if e.out != nil {
			errs = append(errs, e.out.Close())
		}
	}
	return errors.Join(errs...)
}
