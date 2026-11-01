// Package awg — адаптер amneziawg-go (docs/02-engines.md): AmneziaWG 3.1 и WireGuard. Движок работает в процессе
// с сетевым стеком netstack (gVisor): пакеты туннеля не идут через TUN системы, sing-box зовёт соединения стека своим
// выходом tayra-bridge. UDP-сокеты к ноде открывает protectedBind — каждый через VpnService.protect.
//
// Параметры AmneziaWG 3.1 приходят из ленты в именах .conf (Jc, Jmin, …, HeaderProtectionKey — как в awg.json ноды,
// VPN-system internal/protocols/awg.go) и переводятся в ключи UAPI движка (jc, jmin, …, header_protection_key) так
// же, как это делает awg setconf на ноде. Незнакомый параметр — endpoint_invalid, а не пропуск: иначе клиент и нода
// разошлись бы в обфускации незаметно.
package awg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Adapter — адаптер amneziawg-go.
type Adapter struct{}

// Info — модуль, версия и профили.
func (Adapter) Info() engine.Info {
	return engine.Info{Name: "amneziawg", Engines: []string{nativev1.EngineAmneziaWG, nativev1.EngineWireGuard},
		Module: engine.AmneziaWGModule, Version: engine.AmneziaWGVersion, License: engine.AmneziaWGLicense, Built: true,
		Profiles: []string{nativev1.ProfileAmneziaWG, nativev1.ProfileWireGuard}}
}

// Check — может ли сборка запустить вход e (без ключа устройства: его наличие проверяет NewOutbound).
func (a Adapter) Check(e nativev1.Endpoint) error {
	if err := engine.CheckProfile(a.Info(), e); err != nil {
		return err
	}
	_, err := UAPI(engine.OutboundConfig{Endpoint: e, Server: netip.MustParseAddrPort("192.0.2.1:51820"),
		PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32))})
	return err
}

// awgKeys — параметры AmneziaWG 3.1 ленты → ключи UAPI amneziawg-go (device/uapi.go). Значения передаются как есть,
// кроме HeaderProtectionKey (base64 → hex) и on/off (→ true/false).
var awgKeys = map[string]string{
	"Jc": "jc", "Jmin": "jmin", "Jmax": "jmax",
	"S1": "s1", "S2": "s2", "S3": "s3", "S4": "s4",
	"H1": "h1", "H2": "h2", "H3": "h3", "H4": "h4",
	"I1": "i1", "I2": "i2", "I3": "i3", "I4": "i4", "I5": "i5",
	"HeaderProtectionKey":    "header_protection_key",
	"ContentPaddingAddition": "content_padding_addition",
	"RekeyAfterTime":         "rekey_after_time",
	"RekeyTimeout":           "rekey_timeout",
	"RejectAfterTime":        "reject_after_time",
	"KeepaliveTimeout":       "keepalive_timeout",
	"MaxHandshakeAttempts":   "max_handshake_attempts",
	"RandomTrailers":         "random_trailers",
	"DisableCookies":         "disable_cookies",
}

func keyHex(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("not a 32-byte base64 key")
	}
	return hex.EncodeToString(b), nil
}

// UAPI — конфиг движка в формате UAPI (IpcSet): ключ устройства, обфускация 3.1, пир ноды. Содержит секреты: в
// журнал не пишется.
func UAPI(cfg engine.OutboundConfig) (string, error) {
	e := cfg.Endpoint
	c := e.Endpoint
	bad := func(format string, args ...any) error {
		return coreerr.New(coreerr.EndpointInvalid, "awg %s/%s: "+format, append([]any{e.Profile, c.ID}, args...)...)
	}
	if e.Peer == nil {
		return "", bad("peer is missing")
	}
	if cfg.PrivateKey == "" {
		return "", coreerr.New(coreerr.WGKeyMissing, "awg %s/%s: device private key is not set", e.Profile, c.ID)
	}
	priv, err := keyHex(cfg.PrivateKey)
	if err != nil {
		return "", coreerr.New(coreerr.WGKeyMissing, "awg %s/%s: device private key: %v", e.Profile, c.ID, err)
	}
	pub, err := keyHex(c.PublicKey)
	if err != nil {
		return "", bad("server public_key: %v", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	if e.Profile == nativev1.ProfileAmneziaWG {
		if c.AWG == nil || c.AWG.Version != "3.1" {
			return "", bad("awg parameters of version 3.1 are required")
		}
		names := make([]string, 0, len(c.AWG.Parameters))
		for k := range c.AWG.Parameters {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			v := c.AWG.Parameters[k]
			key, ok := awgKeys[k]
			if !ok {
				return "", bad("unknown awg parameter %q", k)
			}
			switch k {
			case "HeaderProtectionKey":
				if v, err = keyHex(v); err != nil {
					return "", bad("HeaderProtectionKey: %v", err)
				}
			case "RandomTrailers", "DisableCookies":
				switch v {
				case "on":
					v = "true"
				case "off":
					v = "false"
				default:
					return "", bad("%s must be on/off", k)
				}
			}
			if strings.ContainsAny(v, "\n\r") {
				return "", bad("%s has a line break", k)
			}
			fmt.Fprintf(&b, "%s=%s\n", key, v)
		}
	} else if c.AWG != nil && len(c.AWG.Parameters) > 0 {
		return "", bad("wireguard endpoint with awg parameters")
	}
	if !cfg.Server.IsValid() {
		return "", bad("server address is not resolved")
	}
	fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\n", pub, cfg.Server)
	if e.Peer.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", e.Peer.Keepalive)
	}
	if len(e.Peer.AllowedIPs) == 0 {
		return "", bad("peer allowed_ips is empty")
	}
	for _, p := range e.Peer.AllowedIPs {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return "", bad("peer allowed_ips: %v", err)
		}
		fmt.Fprintf(&b, "allowed_ip=%s\n", pfx)
	}
	if _, err := Addresses(e.Peer); err != nil {
		return "", bad("%v", err)
	}
	return b.String(), nil
}

// Addresses — адреса устройства в туннеле (peer.address: «10.168.3.4/32», несколько — через запятую).
func Addresses(p *nativev1.WGPeer) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range strings.Split(p.Address, ",") {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("peer address: %v", err)
		}
		out = append(out, pfx.Addr())
	}
	return out, nil
}

// NewOutbound — вход WireGuard/AmneziaWG. Устройство и стек создаются при первом соединении: AmneziaWG с keepalive
// сразу начинает рукопожатие, и держать его для входа, который не выбран, незачем.
func (a Adapter) NewOutbound(_ context.Context, cfg engine.OutboundConfig) (engine.Outbound, error) {
	if err := a.Check(cfg.Endpoint); err != nil {
		return nil, err
	}
	if cfg.Protector == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "awg outbound without a protector")
	}
	uapi, err := UAPI(cfg)
	if err != nil {
		return nil, err
	}
	addrs, err := Addresses(cfg.Endpoint.Peer)
	if err != nil {
		return nil, coreerr.New(coreerr.EndpointInvalid, "awg %s: %v", cfg.Endpoint.Endpoint.ID, err)
	}
	var dns []netip.Addr
	for _, s := range cfg.Endpoint.Peer.DNS {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, coreerr.New(coreerr.EndpointInvalid, "awg %s: peer dns: %v", cfg.Endpoint.Endpoint.ID, err)
		}
		dns = append(dns, ip)
	}
	mtu := cfg.Endpoint.Peer.MTU
	if mtu <= 0 {
		return nil, coreerr.New(coreerr.EndpointInvalid, "awg %s: peer mtu %d", cfg.Endpoint.Endpoint.ID, mtu)
	}
	return &outbound{id: cfg.Endpoint.Endpoint.ID, uapi: uapi, addrs: addrs, dns: dns, mtu: mtu,
		protector: cfg.Protector, log: cfg.Log}, nil
}

type outbound struct {
	id        string
	uapi      string
	addrs     []netip.Addr
	dns       []netip.Addr
	mtu       int
	protector engine.Protector
	log       engine.Logger

	mu     sync.Mutex
	dev    *device.Device
	net    *netstack.Net
	closed bool
}

// up — устройство и стек; ошибка не запоминается: следующее соединение попробует снова (и тоже напишет причину).
func (o *outbound) up() (*netstack.Net, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil, coreerr.New(coreerr.TunnelClosed, "awg %s is closed", o.id)
	}
	if o.net != nil {
		return o.net, nil
	}
	tdev, tnet, err := netstack.CreateNetTUN(o.addrs, o.dns, o.mtu)
	if err != nil {
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "awg %s: netstack", o.id)
	}
	logf := func(level string) func(string, ...any) {
		return func(format string, args ...any) {
			if o.log != nil {
				o.log.Log(level, "awg: "+redact.Line(fmt.Sprintf(format, args...)))
			}
		}
	}
	// Подробный журнал движка (Verbosef) — о каждом рукопожатии и пакете; в журнал службы идут только ошибки.
	dev := device.NewDevice(tdev, &protectedBind{protector: o.protector}, &device.Logger{Verbosef: device.DiscardLogf,
		Errorf: logf(engine.LevelError)})
	if err := dev.IpcSet(o.uapi); err != nil {
		dev.Close()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, fmt.Errorf("%s", redact.Line(err.Error())), "awg %s: config", o.id)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, coreerr.Wrap(coreerr.EngineStartFailed, err, "awg %s: up", o.id)
	}
	o.dev, o.net = dev, tnet
	if o.log != nil {
		o.log.Log(engine.LevelInfo, "awg: device up for endpoint "+o.id)
	}
	return tnet, nil
}

func (o *outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n, err := o.up()
	if err != nil {
		return nil, err
	}
	return n.DialContext(ctx, network, address)
}

func (o *outbound) ListenPacket(context.Context) (net.PacketConn, error) {
	n, err := o.up()
	if err != nil {
		return nil, err
	}
	// Только IPv4 в туннеле — сокет на адресе IPv4 устройства (стек выбирает семейство по локальному адресу); есть
	// и IPv6 — без привязки к адресу.
	var local *net.UDPAddr
	if !slices.ContainsFunc(o.addrs, netip.Addr.Is6) {
		local = net.UDPAddrFromAddrPort(netip.AddrPortFrom(o.addrs[0], 0))
	}
	pc, err := n.ListenUDP(local)
	if err != nil {
		return nil, err
	}
	return udpAddrOnly{pc}, nil
}

func (o *outbound) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	if o.dev != nil {
		o.dev.Close()
		o.dev, o.net = nil, nil
	}
	return nil
}

// udpAddrOnly — стек netstack принимает *net.UDPAddr; другие адреса переводятся, имя — ошибка.
type udpAddrOnly struct{ net.PacketConn }

func (u udpAddrOnly) WriteTo(p []byte, addr net.Addr) (int, error) {
	if a, ok := addr.(*net.UDPAddr); ok {
		return u.PacketConn.WriteTo(p, a)
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return 0, fmt.Errorf("awg udp: destination %T is not an IP address", addr)
	}
	return u.PacketConn.WriteTo(p, net.UDPAddrFromAddrPort(ap))
}
