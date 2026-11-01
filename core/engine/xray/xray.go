// Package xray — адаптер Xray-core (docs/02-engines.md): VLESS (Reality, TLS; raw, XHTTP, WebSocket, gRPC,
// HTTPUpgrade), Trojan и Hysteria2. Каждый вход — свой экземпляр Xray внутри процесса без входов (inbounds): sing-box
// зовёт его через core.Dial / core.DialUDP (выход tayra-bridge, core/engine/singbox), портов на loopback нет.
//
// Параметры подключения — те же, что панель выдаёт приложениям на Xray-core (VPN-system
// internal/subscription/xrayjson.go, xrayOutbound): так клиент ведёт себя как проверенные конфиги Happ. Отличия от
// них — только из-за того, что адрес ноды разрешён заранее (OutboundConfig.Server): имя хоста явно ставится в SNI и в
// заголовок Host там, где Xray взял бы его из адреса.
package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"

	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	cserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	// Обработчики и транспорты, которые нужны выходам этого адаптера (регистрируются в init).
	_ "github.com/xtls/xray-core/app/dispatcher"
	// conf.Build() всегда добавляет proxyman.InboundConfig; без регистрации core.New падает «is not registered»
	// (все входы Xray в AAR, полевой отчёт 25.10.2026). Тесты не ловили: импорт был только в tunnel/live_test.go.
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// Fingerprint — отпечаток uTLS ClientHello, как в конфигах панели для Xray-приложений.
const Fingerprint = "chrome"

// Adapter — адаптер Xray-core.
type Adapter struct{}

// Info — модуль, версия и профили.
func (Adapter) Info() engine.Info {
	return engine.Info{Name: "xray", Engines: []string{nativev1.EngineXray}, Module: engine.XrayModule,
		Version: engine.XrayVersion, License: engine.XrayLicense, Built: true,
		// Shadowsocks без ShadowTLS лента отдаёт движку xray, но конфиг для него ещё не собран и не проверен
		// (Ф0-3): вход получает profile_unsupported, а не запускается непроверенным.
		Profiles: []string{nativev1.ProfileVLESSReality, nativev1.ProfileVLESSXHTTP, nativev1.ProfileVLESSTLS,
			nativev1.ProfileTrojan, nativev1.ProfileHysteria2}}
}

// Check — может ли сборка запустить вход e.
func (a Adapter) Check(e nativev1.Endpoint) error {
	if err := engine.CheckProfile(a.Info(), e); err != nil {
		return err
	}
	_, err := outboundJSON(e, netip.MustParseAddrPort("192.0.2.1:443"))
	return err
}

// outboundJSON — выход Xray к входу e по адресу server. Ошибка — endpoint_invalid: параметры, которые адаптер не
// умеет передать, не заменяются другими.
func outboundJSON(e nativev1.Endpoint, server netip.AddrPort) (map[string]any, error) {
	c := e.Endpoint
	bad := func(format string, args ...any) error {
		return coreerr.New(coreerr.EndpointInvalid, "xray %s/%s: "+format, append([]any{e.Profile, c.ID}, args...)...)
	}
	// Имя для TLS: server_name ленты; нет его — имя хоста входа (Xray взял бы его из адреса, но адрес здесь — IP).
	sni := c.ServerName
	if sni == "" {
		sni = c.Host
	}
	tls := map[string]any{"serverName": sni, "fingerprint": Fingerprint}
	if len(c.ALPN) > 0 {
		tls["alpn"] = c.ALPN
	}
	if c.Certificate != "" {
		// Свой сертификат ноды вместо системных CA: доверяем только ему (проверка сертификатов остаётся,
		// requirements.certificate_verification).
		tls["certificates"] = []any{map[string]any{"usage": "verify", "certificate": strings.Split(strings.TrimSpace(c.Certificate), "\n")}}
		tls["disableSystemRoot"] = true
	}
	stream := map[string]any{}
	switch c.Security {
	case "reality":
		if c.PublicKey == "" || c.ServerName == "" {
			return nil, bad("reality without public_key or server_name")
		}
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{"serverName": c.ServerName, "fingerprint": Fingerprint,
			"publicKey": c.PublicKey, "shortId": c.ShortID}
	case "tls":
		stream["security"] = "tls"
		stream["tlsSettings"] = tls
	default:
		return nil, bad("security %q is not supported (only tls and reality)", c.Security)
	}
	addr, port := server.Addr().String(), int(server.Port())
	o := map[string]any{}
	switch c.Protocol {
	case "vless":
		user := map[string]any{"id": e.Credential, "encryption": "none"}
		if c.Flow != "" {
			user["flow"] = c.Flow
		}
		o["protocol"] = "vless"
		o["settings"] = map[string]any{"vnext": []any{map[string]any{"address": addr, "port": port, "users": []any{user}}}}
	case "trojan":
		o["protocol"] = "trojan"
		o["settings"] = map[string]any{"servers": []any{map[string]any{"address": addr, "port": port, "password": e.Credential}}}
	case "hysteria2":
		if c.Security != "tls" {
			return nil, bad("hysteria2 requires tls")
		}
		if _, ok := tls["alpn"]; !ok {
			// Как у панели: Hysteria2 без ALPN в ленте — h3 (так ждёт сервер).
			tls["alpn"] = []string{"h3"}
		}
		o["protocol"] = "hysteria"
		o["settings"] = map[string]any{"version": 2, "address": addr, "port": port}
		stream["network"] = "hysteria"
		stream["hysteriaSettings"] = map[string]any{"version": 2, "auth": e.Credential}
		if fm := hysteria2FinalMask(c); fm != nil {
			stream["finalmask"] = fm
		}
		o["streamSettings"] = stream
		return o, nil
	default:
		return nil, bad("protocol %q is not supported", c.Protocol)
	}
	// Заголовок Host транспортов: http_host ленты; нет его — имя хоста входа (Xray взял бы адрес).
	host := c.HTTPHost
	if host == "" {
		host = c.Host
	}
	switch c.Network {
	case "", "raw", "tcp":
		stream["network"] = "tcp"
	case "xhttp":
		x := map[string]any{"path": c.Path, "host": host}
		if c.Mode != "" {
			x["mode"] = c.Mode
		}
		stream["network"], stream["xhttpSettings"] = "xhttp", x
	case "ws":
		stream["network"], stream["wsSettings"] = "ws", map[string]any{"path": c.Path, "host": host}
	case "grpc":
		stream["network"], stream["grpcSettings"] = "grpc", map[string]any{"serviceName": c.ServiceName}
	case "httpupgrade":
		stream["network"], stream["httpupgradeSettings"] = "httpupgrade", map[string]any{"path": c.Path, "host": host}
	default:
		return nil, bad("network %q is not supported", c.Network)
	}
	if c.Flow != "" && stream["network"] != "tcp" {
		return nil, bad("flow %q requires raw/tcp", c.Flow)
	}
	o["streamSettings"] = stream
	return o, nil
}

// hysteria2FinalMask — Salamander и смена портов Hysteria2 в finalmask Xray v26.3.27 (VPN-system docs/02, «Hysteria2:
// Salamander и смена портов»): маска UDP salamander (та же, что у ноды) и quicParams.udpHop — диапазон «from-to» и
// интервал. Интервал передаётся всегда: без него Xray этой версии порт не меняет (значение по умолчанию в udphop —
// 30 с в наносекундах, а умножается оно ещё на секунду). Диапазон — отрезками без портов hop.except
// («from-to,from-to», PortHop.Ranges): на порты других служб ноды клиент не шлёт. Сокеты новых портов набирает тот же
// защищённый набор номера (internet.DialSystem → protectedDialer), что и основной. nil — ни того, ни другого во
// входе нет.
func hysteria2FinalMask(c nativev1.Connection) map[string]any {
	if c.Obfs == nil && c.Hop == nil {
		return nil
	}
	fm := map[string]any{}
	if c.Obfs != nil {
		fm["udp"] = []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": c.Obfs.Password}}}
	}
	if h := c.Hop; h != nil {
		ranges := h.Ranges()
		ports := make([]string, len(ranges))
		for i, r := range ranges {
			ports[i] = fmt.Sprintf("%d-%d", r.From, r.To)
		}
		fm["quicParams"] = map[string]any{"udpHop": map[string]any{"ports": strings.Join(ports, ","),
			"interval": h.Interval}}
	}
	return fm
}

// ConfigJSON — конфиг экземпляра Xray для входа: один выход, без входов, без журнала в файл (журнал — через
// redact в журнал службы, installLog). Для тестов и проверки сборки конфига.
func ConfigJSON(cfg engine.OutboundConfig) ([]byte, error) {
	o, err := outboundJSON(cfg.Endpoint, cfg.Server)
	if err != nil {
		return nil, err
	}
	o["tag"] = "node"
	return json.Marshal(map[string]any{"outbounds": []any{o}})
}

// NewOutbound — экземпляр Xray для входа; соединений не открывает, пока через него не пойдёт трафик.
func (a Adapter) NewOutbound(_ context.Context, cfg engine.OutboundConfig) (engine.Outbound, error) {
	if err := a.Check(cfg.Endpoint); err != nil {
		return nil, err
	}
	if cfg.Protector == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "xray outbound without a protector")
	}
	b, err := ConfigJSON(cfg)
	if err != nil {
		return nil, err
	}
	conf, err := serial.DecodeJSONConfig(bytes.NewReader(b))
	if err != nil {
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "xray config for %s", cfg.Endpoint.Endpoint.ID)
	}
	pb, err := conf.Build()
	if err != nil {
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "build xray config for %s", cfg.Endpoint.Endpoint.ID)
	}
	// Журнал Xray (app/log) выключен: он писал бы в stdout/файл с адресами. Сообщения идут через installLog.
	pb.App = slices.DeleteFunc(pb.App, func(m *cserial.TypedMessage) bool { return strings.HasSuffix(m.Type, "app.log.Config") })
	installDialer(cfg.Protector)
	installLog(cfg.Log)
	inst, err := core.New(pb)
	if err != nil {
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "create xray instance for %s", cfg.Endpoint.Endpoint.ID)
	}
	if err := inst.Start(); err != nil {
		closeErr := inst.Close()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, fmt.Errorf("%w (close: %v)", err, closeErr),
			"start xray instance for %s", cfg.Endpoint.Endpoint.ID)
	}
	return &outbound{inst: inst}, nil
}

// outbound — экземпляр Xray одного входа.
type outbound struct {
	inst *core.Instance
	once sync.Once
	err  error
}

// DialContext — TCP через вход. Контекст набора номера не ограничивает жизнь соединения: Xray держит канал, пока
// соединение не закрыто (core.Dial возвращается сразу, связь с нодой поднимается в фоне).
func (o *outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dest, err := xnet.ParseDestination(network + ":" + address)
	if err != nil {
		return nil, fmt.Errorf("xray dial %s: %w", network, err)
	}
	return core.Dial(context.WithoutCancel(ctx), o.inst, dest)
}

// ListenPacket — UDP через вход (Full Cone через диспетчер Xray).
func (o *outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	pc, err := core.DialUDP(context.WithoutCancel(ctx), o.inst)
	if err != nil {
		return nil, err
	}
	return udpAddrOnly{pc}, nil
}

func (o *outbound) Close() error {
	o.once.Do(func() { o.err = o.inst.Close() })
	return o.err
}

// udpAddrOnly — диспетчер Xray понимает только *net.UDPAddr (иначе паника в DestinationFromAddr): другой адрес —
// ошибка, а не падение процесса.
type udpAddrOnly struct{ net.PacketConn }

func (u udpAddrOnly) WriteTo(p []byte, addr net.Addr) (int, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return u.PacketConn.WriteTo(p, a)
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return 0, fmt.Errorf("xray udp: destination %T is not an IP address", addr)
		}
		return u.PacketConn.WriteTo(p, net.UDPAddrFromAddrPort(ap))
	}
}

var logOnce sync.Once
var logTarget struct {
	sync.Mutex
	l engine.Logger
}

// installLog — сообщения Xray (common/log) — в журнал службы через redact, уровень warning и выше.
func installLog(l engine.Logger) {
	logTarget.Lock()
	logTarget.l = l
	logTarget.Unlock()
	logOnce.Do(func() { xlog.RegisterHandler(logHandler{}) })
}

type logHandler struct{}

func (logHandler) Handle(msg xlog.Message) {
	level := engine.LevelInfo
	if g, ok := msg.(*xlog.GeneralMessage); ok {
		switch g.Severity {
		case xlog.Severity_Debug, xlog.Severity_Info:
			return // подробности соединений в журнал не пишутся
		case xlog.Severity_Warning:
			level = engine.LevelWarn
		case xlog.Severity_Error:
			level = engine.LevelError
		}
	} else {
		return // журнал доступа (AccessMessage) — адреса сайтов, не пишется
	}
	logTarget.Lock()
	l := logTarget.l
	logTarget.Unlock()
	if l != nil {
		l.Log(level, "xray: "+redact.Line(msg.String()))
	}
}
