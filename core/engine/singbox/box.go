package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	sbservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tun"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Box — работающий sing-box туннеля.
type Box struct {
	box      *box.Box
	platform *platform
	cancel   context.CancelFunc
	selector *group.Selector

	closeOnce sync.Once
	closeErr  error
}

// BridgeOptions — параметры выхода tayra-bridge: ref — тег входа, чей объект движка зовётся.
type BridgeOptions struct {
	Ref string `json:"ref"`
}

type dialersKey struct{}

// registries — только то, что нужно туннелю: TUN, direct, selector, профили sing-box и Trojan, мост к движкам,
// DNS через туннель (DoH, UDP) и DNS сети телефона для приложений «напрямую через Tayra» (TypeNetworkDNS). Остальные протоколы sing-box в сборку не входят (размер, R3 плана).
func registries(ctx context.Context) context.Context {
	in := inbound.NewRegistry()
	tun.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	group.RegisterSelector(out)
	shadowsocks.RegisterOutbound(out)
	shadowtls.RegisterOutbound(out)
	anytls.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	registerQUIC(out)
	outbound.Register[BridgeOptions](out, TypeBridge, newBridge)
	d := dns.NewTransportRegistry()
	transport.RegisterHTTPS(d)
	transport.RegisterUDP(d)
	registerNetworkDNS(d)
	return box.Context(ctx, in, out, endpoint.NewRegistry(), d, sbservice.NewRegistry(), certificate.NewRegistry())
}

// StartOptions — запуск sing-box.
type StartOptions struct {
	Spec Spec
	// TunFD — дескриптор TUN службы (VpnService.Builder.establish); sing-box работает с его копией. На Windows — 0:
	// TUN создаёт sing-box (Spec.SystemTun).
	TunFD int
	// Network — сеть телефона под туннелем (Android). На Windows — пустая: сеть по умолчанию sing-box находит сам
	// (монитор маршрутов sing-tun), а сокеты привязывает Protector службы.
	Network   NetworkInterface
	Protector engine.Protector
	Log       engine.Logger
	// Owner — владелец соединения из TUN; обязателен, если Spec.Blocked не пуст или есть приложения «напрямую через
	// Tayra» (Spec.Direct): иначе ни «Без интернета», ни их не узнать — запуск отказывает, а не пропускает молча.
	Owner engine.OwnerFinder
	// NetworkDNS — DNS сети телефона под туннелем для приложений Spec.Direct (TypeNetworkDNS); обязателен, если они есть.
	NetworkDNS NetworkResolver
}

// Start — собрать конфиг и запустить sing-box.
func Start(ctx context.Context, o StartOptions) (*Box, error) {
	if !tagsBuilt {
		return nil, coreerr.New(coreerr.EngineNotBuilt, "sing-box is built without tags %s", BuildTags)
	}
	if o.Protector == nil || o.Log == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "sing-box start without a protector or a logger")
	}
	// TUN и сеть под туннелем — по платформе: Android — дескриптор службы и сеть телефона от неё, Windows — TUN и сеть
	// находит сам sing-box (platform_tunfd.go, platform_windows.go).
	if err := checkPlatform(o); err != nil {
		return nil, err
	}
	if len(o.Spec.Blocked) > 0 && o.Owner == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "blocked apps without a connection owner finder")
	}
	if o.Spec.Direct.Active() && (o.Owner == nil || o.NetworkDNS == nil) {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "apps directly through tayra without a connection owner finder or the network dns")
	}
	cfg, err := Config(o.Spec)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode sing-box config: %w", err)
	}
	// Кэш sing-box — заново при каждом запуске (Spec.CacheDir).
	if err := os.Remove(filepath.Join(o.Spec.CacheDir, "cache.db")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "remove old sing-box cache")
	}
	dialers := map[string]engine.Dialer{}
	for _, e := range o.Spec.Entries {
		if d, ok := e.Outbound.(engine.Dialer); ok {
			dialers[e.Tag] = d
		}
	}
	// Жизнь sing-box — до Box.Close, а не до конца контекста запуска: служба Windows запускает туннель в контексте своей
	// операции подключения (service.Machine.exec), и тот отменяется, как только операция кончилась — сразу после
	// «подключено». От отменённого контекста sing-box обрывал каждое новое соединение из TUN (стек gVisor: «report
	// handshake success: broken pipe» через 0 мс) и запросы DNS, а замер шёл мимо TUN и отвечал (полевой отчёт 0.9.2,
	// 03.11.2026; docs/08, «Туннель»). Значения контекста запуска остаются, отмена — нет.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	ctx = filemanager.WithDefault(ctx, o.Spec.CacheDir, o.Spec.CacheDir, os.Getuid(), os.Getgid())
	ctx = context.WithValue(ctx, dialersKey{}, dialers)
	ctx = context.WithValue(ctx, networkDNSKey{}, networkDNSDeps{r: o.NetworkDNS, log: o.Log})
	ctx = registries(ctx)
	p := &platform{tunFD: o.TunFD, protector: o.Protector, iface: o.Network, log: o.Log}
	if len(o.Spec.Blocked) > 0 || o.Spec.Direct.Active() {
		p.owner = o.Owner
	}
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, p)
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, errors.New(redact.Line(err.Error())), "parse sing-box config")
	}
	level, err := log.ParseLevel(o.Spec.LogLevel)
	if err != nil {
		cancel()
		return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "sing-box log level")
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts, PlatformLogWriter: logWriter{l: o.Log, level: level}})
	if err != nil {
		cancel()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, errors.New(redact.Line(err.Error())), "create sing-box")
	}
	if err := checkCertificateStore(ctx); err != nil {
		closeErr := b.Close()
		cancel()
		return nil, errors.Join(err, closeErr)
	}
	o.Log.Log(engine.LevelInfo, certificateStoreLine)
	if err := b.Start(); err != nil {
		closeErr := b.Close()
		cancel()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, errors.New(redact.Line(errors.Join(err, closeErr).Error())), "start sing-box")
	}
	// Сеть телефона — сразу, а не из фоновой задачи sing-box после запуска: первый же замер после Start иначе мог бы
	// не найти интерфейс («no available network interface»).
	if err := b.Network().UpdateInterfaces(); err != nil {
		closeErr := b.Close()
		cancel()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, errors.Join(err, closeErr), "sing-box network interfaces")
	}
	sel, ok := b.Outbound().Outbound(TagVPN)
	selector, isSel := sel.(*group.Selector)
	if !ok || !isSel {
		closeErr := b.Close()
		cancel()
		return nil, errors.Join(fmt.Errorf("sing-box: outbound %q is not a selector", TagVPN), closeErr)
	}
	return &Box{box: b, platform: p, cancel: cancel, selector: selector}, nil
}

// certificateStoreLine — строка журнала при запуске sing-box: каким корням доверяет проверка TLS (без адресов).
var certificateStoreLine = fmt.Sprintf("sing-box certificate store: %s (embedded in sing-box %s); Android system and "+
	"user-installed CAs are not trusted, an endpoint with its own certificate trusts only it", CertificateStore, engine.SingBoxVersion)

// checkCertificateStore — sing-box после box.New проверяет TLS входов хранилищем CertificateStore: оно создано, это
// нужное хранилище и в нём есть корни. Иначе (sing-box не создал хранилище, взял другое — например, после обновления
// sing-box с другим разбором конфига) — отказ запуска, а не проверка корнями телефона, которые приняли бы и
// пользовательский корень (CertificateStore).
func checkCertificateStore(ctx context.Context) error {
	store := service.FromContext[adapter.CertificateStore](ctx)
	if store == nil {
		return coreerr.New(coreerr.EngineStartFailed, "sing-box certificate store %q is not loaded", CertificateStore)
	}
	kind, ok := store.(interface{ StoreKind() string })
	if !ok || kind.StoreKind() != CertificateStore || !store.ExclusiveAnchors() {
		got := "unknown"
		if ok {
			got = kind.StoreKind()
		}
		return coreerr.New(coreerr.EngineStartFailed, "sing-box certificate store is %q, want %q", got, CertificateStore)
	}
	if store.Pool() == nil {
		return coreerr.New(coreerr.EngineStartFailed, "sing-box certificate store %q has no root pool", CertificateStore)
	}
	return nil
}

// Select — сменить вход без перезапуска TUN: новые соединения идут через tag, старые рвутся (interrupt), мимо
// туннеля в это время ничего не уходит — правила и TUN те же.
func (b *Box) Select(tag string) error {
	if !b.selector.SelectOutbound(tag) {
		return coreerr.New(coreerr.EndpointNotFound, "endpoint tag %q is not in the tunnel", tag)
	}
	return nil
}

// Selected — тег текущего входа.
func (b *Box) Selected() string { return b.selector.Now() }

// Dial — TCP через конкретный вход (замер): мимо выбора и правил маршрута.
func (b *Box) Dial(ctx context.Context, tag, address string) (net.Conn, error) {
	o, ok := b.box.Outbound().Outbound(tag)
	if !ok {
		return nil, coreerr.New(coreerr.EndpointNotFound, "endpoint tag %q is not in the tunnel", tag)
	}
	return o.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(address))
}

// SetNetwork — новая сеть телефона (Ф1-1): sing-box сбрасывает соединения. На Windows смену сети sing-box видит сам
// (монитор маршрутов), вызов — ошибка (platform_windows.go).
func (b *Box) SetNetwork(n NetworkInterface) error {
	if err := checkSetNetwork(); err != nil {
		return err
	}
	if err := n.valid(); err != nil {
		return err
	}
	b.platform.setNetwork(n)
	return nil
}

// Close — остановить sing-box (TUN службы остаётся открытым: закрывается только копия дескриптора).
func (b *Box) Close() error {
	b.closeOnce.Do(func() {
		b.closeErr = b.box.Close()
		b.cancel()
	})
	return b.closeErr
}

// bridge — выход sing-box к объекту движка (engine.Dialer) в том же процессе.
type bridge struct {
	outbound.Adapter
	d engine.Dialer
}

func newBridge(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, o BridgeOptions) (adapter.Outbound, error) {
	m, _ := ctx.Value(dialersKey{}).(map[string]engine.Dialer) //nolint:errcheck // нет значения — m nil, ошибка ниже
	d, ok := m[o.Ref]
	if !ok {
		return nil, fmt.Errorf("%s %s: no engine object for ref %q", TypeBridge, tag, o.Ref)
	}
	return &bridge{Adapter: outbound.NewAdapter(TypeBridge, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil), d: d}, nil
}

func (b *bridge) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	return b.d.DialContext(ctx, N.NetworkName(network), dest.String())
}

func (b *bridge) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return b.d.ListenPacket(ctx)
}

// logWriter — журнал sing-box → журнал службы, без адресов (redact). Платформе sing-box отдаёт все уровни, поэтому
// уровень log.level конфига применяется здесь.
type logWriter struct {
	l     engine.Logger
	level log.Level
}

func (w logWriter) WriteMessage(level log.Level, message string) {
	if level > w.level {
		return
	}
	var lv string
	switch {
	case level <= log.LevelError:
		lv = engine.LevelError
	case level == log.LevelWarn:
		lv = engine.LevelWarn
	case level == log.LevelInfo:
		lv = engine.LevelInfo
	default:
		lv = engine.LevelDebug
	}
	message = strings.TrimSpace(ansi.ReplaceAllString(message, ""))
	w.l.Log(lv, "sing-box: "+redact.Line(message)+destinationFamily(message))
}

// openConnection — адрес назначения в строке sing-box об отказе набора («open connection to 192.0.2.1:443 using …»,
// «open connection to [2001:db8::1]:443 using …»).
var openConnection = regexp.MustCompile(`open connection to (\S+) using `)

// destinationFamily — « (destination ipv4)» или « (destination ipv6)» для строки об отказе набора: адрес журнал
// вычищает ([ip]), а семейство показывает, какой путь отказал (полевой журнал 0.9.3+25: сотни «unreachable network»
// мимо VPN — по IPv6, у Wi-Fi его нет). Имя вместо адреса и другие строки — пусто.
func destinationFamily(message string) string {
	m := openConnection.FindStringSubmatch(message)
	if m == nil {
		return ""
	}
	a, err := netip.ParseAddrPort(m[1])
	if err != nil {
		return ""
	}
	if a.Addr().Unmap().Is4() {
		return " (destination ipv4)"
	}
	return " (destination ipv6)"
}

var _ log.PlatformWriter = logWriter{}

// ansi — цвета терминала в строках sing-box (в журнал службы не нужны).
var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// Validate — собрать конфиг и разобрать его так же, как Start (те же типы и реестры), ничего не запуская: проверка
// сборки конфига в тестах и до запуска.
func Validate(s Spec) error {
	cfg, err := Config(s)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode sing-box config: %w", err)
	}
	_, err = sjson.UnmarshalExtendedContext[option.Options](registries(context.Background()), raw)
	if err != nil {
		return coreerr.Wrap(coreerr.EngineStartFailed, errors.New(redact.Line(err.Error())), "parse sing-box config")
	}
	return nil
}
