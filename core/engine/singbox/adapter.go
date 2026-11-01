// Package singbox — sing-box (docs/02-engines.md): единственный владелец TUN (TUN, DNS, маршруты, защита от утечек)
// и адаптер собственных профилей sing-box — Shadowsocks-2022 + ShadowTLS v3, TUIC v5, AnyTLS, а также Trojan, который
// лента отдаёт движку xray (замена TrojanTakeover: ошибка Trojan-клиента Xray 26.3.27).
//
// Параметры выходов — те же, что панель выдаёт в конфиге sing-box (VPN-system internal/subscription/protocols.go,
// EndpointOutbounds); отличие одно — адрес ноды разрешён заранее (engine.OutboundConfig.Server), поэтому имя хоста
// явно ставится в tls.server_name, где sing-box взял бы его из адреса.
package singbox

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// BuildTags — теги сборки, без которых sing-box не умеет нужного: gVisor (стек TUN без портов), QUIC (TUIC),
// uTLS (отпечаток Chrome), badlinkname и tfogo_checklinkname0 — как в сборке libbox (go:linkname в sing-box и
// tfo-go; вместе с -ldflags=-checklinkname=0). Те же теги — в CI и в gomobile bind (docs/04-build-and-release.md).
const BuildTags = "with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0"

// Fingerprint — отпечаток uTLS, как у панели.
const Fingerprint = "chrome"

// TrojanTakeover — Trojan, который лента отдаёт движку xray, эта сборка запускает в sing-box: выход Trojan Xray-core
// v26.3.27 (версия нод, обновлять её отдельно от нод нельзя) рвёт соединение, если первая порция данных больше 8 КБ
// (XTLS/Xray-core#5287, исправлено в v26.9.9), а sing-box этот случай проходит (живой тест, «первая запись 64 КБ»).
// Транспорты — все, что панель выдаёт Trojan, кроме XHTTP: его в sing-box нет, Trojan по XHTTP остаётся у Xray с
// этой ошибкой (docs/02-engines.md, «Известные ошибки движков»). "" — как raw (так его понимает и адаптер Xray).
var TrojanTakeover = engine.Takeover{Engine: nativev1.EngineXray, Profile: nativev1.ProfileTrojan,
	Networks: []string{"", "raw", "tcp", "ws", "grpc", "httpupgrade"},
	Reason:   fmt.Sprintf("Xray-core %s Trojan client drops the connection on a first write over 8 KB (XTLS/Xray-core#5287)", engine.XrayVersion)}

// Adapter — адаптер собственных профилей sing-box и Trojan (TrojanTakeover).
type Adapter struct{}

func (Adapter) Info() engine.Info {
	return engine.Info{Name: "sing-box", Engines: []string{nativev1.EngineSingBox}, Module: engine.SingBoxModule,
		Version: engine.SingBoxVersion, License: engine.SingBoxLicense, Built: tagsBuilt,
		Profiles: []string{nativev1.ProfileSSShadowTLS, nativev1.ProfileTUIC, nativev1.ProfileAnyTLS, nativev1.ProfileTrojan},
		Takes:    []engine.Takeover{TrojanTakeover}}
}

func (a Adapter) Check(e nativev1.Endpoint) error {
	if err := engine.CheckProfile(a.Info(), e); err != nil {
		return err
	}
	if !tagsBuilt {
		return coreerr.New(coreerr.EngineNotBuilt, "sing-box is built without tags %s", BuildTags)
	}
	_, err := outbounds(e, netip.MustParseAddrPort("192.0.2.1:443"), "check")
	return err
}

// outbounds — выходы sing-box ко входу e: первый — вход с тегом tag, второй (если есть) — транспорт ShadowTLS.
func outbounds(e nativev1.Endpoint, server netip.AddrPort, tag string) ([]map[string]any, error) {
	c := e.Endpoint
	bad := func(format string, args ...any) error {
		return coreerr.New(coreerr.EndpointInvalid, "sing-box %s/%s: "+format, append([]any{e.Profile, c.ID}, args...)...)
	}
	sni := c.ServerName
	if sni == "" {
		sni = c.Host
	}
	addr, port := server.Addr().String(), int(server.Port())
	// uTLS — только у ShadowTLS (как у панели): QUIC (TUIC) его не поддерживает, у AnyTLS панель его не задаёт.
	tls := map[string]any{"enabled": true, "server_name": sni}
	if len(c.ALPN) > 0 {
		tls["alpn"] = c.ALPN
	}
	if c.Certificate != "" {
		// Свой сертификат ноды вместо системных CA (проверка остаётся, requirements.certificate_verification).
		tls["certificate"] = c.Certificate
	}
	o := map[string]any{"type": c.Protocol, "tag": tag, "server": addr, "server_port": port}
	switch e.Profile {
	case nativev1.ProfileSSShadowTLS:
		s := c.ShadowTLS
		if c.Protocol != "shadowsocks" || s == nil || s.Version != 3 || s.Password == "" || s.ServerName == "" || c.SSMethod == "" {
			return nil, bad("shadowsocks with shadowtls v3, password, server_name and ss_method is required")
		}
		// Shadowsocks-2022 внутри ShadowTLS (detour): credential ленты — «ключ сервера:ключ устройства».
		transport := tag + "-shadowtls"
		o["method"], o["password"], o["detour"] = c.SSMethod, e.Credential, transport
		// UDP — как объявила нода (udp_over_tcp ленты, как у конфига sing-box панели): ShadowTLS несёт только TCP.
		switch c.UDPOverTCP {
		case nativev1.UDPOverTCPVersion:
			// UDP (DNS, QUIC, звонки) — внутри TCP-соединения Shadowsocks; на ноде его обслуживает Xray.
			o["udp_over_tcp"] = map[string]any{"enabled": true, "version": nativev1.UDPOverTCPVersion}
		case 0:
			// Нода UoT не объявила (агент старее 24.10.2026): UDP через вход не передаётся (так решено в VPN-system
			// docs/02 — без подстановки). Не включаем UoT сами — нода могла бы его не обслуживать — и не шлём UDP
			// отдельными пакетами на порт ShadowTLS, где их никто не принимает: вход только TCP, и UDP приложений
			// (QUIC, звонки) sing-box отклоняет сразу с ошибкой в журнале. DNS туннеля по умолчанию — DoH, то есть
			// TCP, он работает; резолвер udp:// через такой вход не ответит. Строка журнала — в NewOutbound.
			o["network"] = "tcp"
		default:
			// Сюда не дойти: другую версию отсекает разбор ленты (nativev1, endpoint_invalid).
			return nil, bad("udp_over_tcp %d is not supported", c.UDPOverTCP)
		}
		return []map[string]any{o, {"type": "shadowtls", "tag": transport, "server": addr, "server_port": port,
			"version": 3, "password": s.Password, "tls": map[string]any{"enabled": true, "server_name": s.ServerName,
				"utls": map[string]any{"enabled": true, "fingerprint": Fingerprint}}}}, nil
	case nativev1.ProfileTUIC:
		if c.Protocol != "tuic" {
			return nil, bad("protocol %q", c.Protocol)
		}
		// Как у панели: uuid и пароль — учётные данные устройства, управление перегрузкой — bbr.
		o["uuid"], o["password"], o["congestion_control"], o["tls"] = e.DeviceUUID, e.Credential, "bbr", tls
	case nativev1.ProfileAnyTLS:
		if c.Protocol != "anytls" {
			return nil, bad("protocol %q", c.Protocol)
		}
		o["password"], o["tls"] = e.Credential, tls
	case nativev1.ProfileTrojan:
		if err := trojanOutbound(o, e, tls); err != nil {
			return nil, bad("%v", err)
		}
	default:
		return nil, bad("profile is not served by sing-box")
	}
	return []map[string]any{o}, nil
}

// trojanOutbound — выход Trojan + TLS (TrojanTakeover) с транспортом ленты. Параметры — как у выхода Trojan адаптера Xray
// (VPN-system xrayjson.go) и подключения Trojan в конфиге sing-box панели (protocols.go, EndpointOutbounds):
//   - TLS — server_name ленты (нет его — имя хоста входа), ALPN ленты, свой сертификат ноды; отпечаток uTLS Chrome,
//     как был у Xray (у панели в формате sing-box uTLS только у Reality): переход на sing-box не меняет ClientHello,
//     который видит сеть;
//   - заголовок Host у WebSocket и HTTPUpgrade — http_host ленты, нет его — имя хоста входа (адрес здесь — IP);
//   - gRPC — service_name; sing-box собран без with_grpc, поэтому это его gun-lite (HTTP/2), совместимый с gRPC Xray;
//   - XHTTP sing-box не умеет — такой вход сюда не приходит (TrojanTakeover), а пришедший — ошибка, не raw.
func trojanOutbound(o map[string]any, e nativev1.Endpoint, tls map[string]any) error {
	c := e.Endpoint
	if c.Protocol != "trojan" {
		return fmt.Errorf("protocol %q", c.Protocol)
	}
	if c.Security != "tls" {
		return fmt.Errorf("security %q (trojan requires tls)", c.Security)
	}
	if c.Flow != "" {
		return fmt.Errorf("flow %q is not for trojan", c.Flow)
	}
	tls["utls"] = map[string]any{"enabled": true, "fingerprint": Fingerprint}
	o["password"], o["tls"] = e.Credential, tls
	host := c.HTTPHost
	if host == "" {
		host = c.Host
	}
	switch c.Network {
	case "", "raw", "tcp":
	case "ws":
		o["transport"] = map[string]any{"type": "ws", "path": c.Path, "headers": map[string]string{"Host": host}}
	case "grpc":
		if c.ServiceName == "" {
			return fmt.Errorf("grpc without service_name")
		}
		o["transport"] = map[string]any{"type": "grpc", "service_name": c.ServiceName}
	case "httpupgrade":
		o["transport"] = map[string]any{"type": "httpupgrade", "path": c.Path, "host": host}
	default:
		return fmt.Errorf("network %q is not supported by sing-box", c.Network)
	}
	return nil
}

// NewOutbound — фрагмент конфига sing-box для входа.
func (a Adapter) NewOutbound(_ context.Context, cfg engine.OutboundConfig) (engine.Outbound, error) {
	if err := a.Check(cfg.Endpoint); err != nil {
		return nil, err
	}
	if !cfg.Server.IsValid() {
		return nil, coreerr.New(coreerr.EndpointInvalid, "sing-box %s: server address is not resolved", cfg.Endpoint.Endpoint.ID)
	}
	if e := cfg.Endpoint; e.Profile == nativev1.ProfileSSShadowTLS && cfg.Log != nil {
		key := cfg.Node.Name + "/" + e.Endpoint.ID
		if e.Endpoint.UDPOverTCP == 0 {
			cfg.Log.Log(engine.LevelWarn, fmt.Sprintf("tunnel endpoint %s: udp_over_tcp is not declared by the node, "+
				"UDP (DNS over UDP, QUIC) does not go through this endpoint", key))
		} else {
			cfg.Log.Log(engine.LevelInfo, fmt.Sprintf("tunnel endpoint %s: UDP goes over TCP (udp_over_tcp %d from the feed)",
				key, e.Endpoint.UDPOverTCP))
		}
	}
	return configOutbound{e: cfg.Endpoint, server: cfg.Server}, nil
}

type configOutbound struct {
	e      nativev1.Endpoint
	server netip.AddrPort
}

func (c configOutbound) SingBoxOutbounds(tag string) ([]map[string]any, error) {
	return outbounds(c.e, c.server, tag)
}

func (configOutbound) Close() error { return nil }
