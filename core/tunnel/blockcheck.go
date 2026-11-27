package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"

	"github.com/kfkmv/android-vpn-client/core/blockcheck"
	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// DNS-проверка имени входа (BlockCheckResult.DNS).
const (
	DNSNotNeeded = "not_needed" // адрес входа в ленте — IP
	DNSOK        = "ok"         // имя разрешается в тот же адрес, что при запуске
	DNSChanged   = "changed"    // имя разрешается, но не в адрес запуска (подмена DNS сети или смена адреса ноды)
	DNSFailed    = "failed"     // имя не разрешается DNS сети телефона
)

// BlockCheckResult — итог проверок блокировки входа для службы: отчёт blockcheck, DNS имени входа и входы ленты,
// которых касается вывод (Affected — ключи «нода/id», без адресов: по ним «Авто» откладывает варианты, docs/07,
// «Проверки блокировок»). Адресов, имён и ключей здесь нет.
type BlockCheckResult struct {
	blockcheck.Report
	Key      string   `json:"key"`
	DNS      string   `json:"dns"`
	Affected []string `json:"affected"`
}

// targetOf — цель проверок для входа: класс по параметрам подключения (docs/07, «Проверки блокировок»).
func targetOf(e *entry) blockcheck.Target {
	c := e.ep.Endpoint
	t := blockcheck.Target{Server: e.server, ALPN: c.ALPN}
	t.QUIC = c.Protocol == "hysteria2" || c.Protocol == "tuic"
	t.UDP = !t.QUIC && (e.ep.Peer != nil || e.Profile == nativev1.ProfileAmneziaWG || e.Profile == nativev1.ProfileWireGuard)
	// Salamander: обычным QUIC такой вход не проверить (нода молчит) — только передачей через туннель.
	t.Obfuscated = c.Obfs != nil
	switch {
	case c.ShadowTLS != nil && c.ShadowTLS.ServerName != "":
		t.Class, t.ServerName = blockcheck.ClassDonorTLS, c.ShadowTLS.ServerName
	case c.Security == "reality" && c.ServerName != "":
		t.Class, t.ServerName = blockcheck.ClassDonorTLS, c.ServerName
	case (c.Security == "tls" || t.QUIC) && c.ServerName != "":
		t.ServerName = c.ServerName
		if _, _, ok := blockcheck.SplitPanelName(c.ServerName); ok {
			t.Class = blockcheck.ClassPanelTLS
		} else {
			t.Class = blockcheck.ClassNamedTLS
		}
	default:
		t.Class = blockcheck.ClassPlain
	}
	return t
}

// udp — вход передаёт данные по UDP (для «IP или порт» и «замедления» откладываются входы того же адреса и того же
// транспорта: блокировку UDP вход по TCP на том же IP обходит).
func (t blockTarget) udp() bool { return t.QUIC || t.UDP || t.Obfuscated }

type blockTarget struct {
	blockcheck.Target
	key  string
	node string
	// profile — профиль ленты (trojan, anytls, ss_shadowtls…): «протокол узнан и оборван» касается всех входов профиля.
	profile string
}

// BlockCheck — проверки блокировки входа key мимо туннеля (сокеты защищает Platform, DNS — сеть телефона) и вывод.
// Работает и после закрытия туннеля: адреса берутся при вызове, проверке 6 тогда передавать нечем — skipped.
func (t *Tunnel) BlockCheck(ctx context.Context, key string, o blockcheck.Options) (BlockCheckResult, error) {
	t.mu.Lock()
	e := t.find(key)
	if e == nil || !e.server.IsValid() {
		t.mu.Unlock()
		return BlockCheckResult{}, coreerr.New(coreerr.EndpointNotFound, "endpoint %s is not in the tunnel", key)
	}
	var all []blockTarget
	for _, x := range t.entries {
		if x.server.IsValid() {
			all = append(all, blockTarget{Target: targetOf(x), key: x.Key, node: x.Node, profile: x.Profile})
		}
	}
	box, tag, host := t.box, e.tag, e.ep.Endpoint.Host
	closed := t.closed
	t.mu.Unlock()

	target := blockTarget{Target: targetOf(e), key: key, node: e.Node, profile: e.Profile}
	target.OtherZone = otherZone(target, all)
	env := blockcheck.Env{
		DialTCP: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			d := net.Dialer{Control: protectControl(t.p)}
			return d.DialContext(ctx, "tcp", a.String())
		},
		ListenUDP: func(ctx context.Context, a netip.AddrPort) (net.PacketConn, error) {
			lc := net.ListenConfig{Control: protectControl(t.p)}
			network, local := "udp4", "0.0.0.0:0"
			if a.Addr().Is6() {
				network, local = "udp6", "[::]:0"
			}
			return lc.ListenPacket(ctx, network, local)
		},
		Transfer: func(ctx context.Context, url string) (*http.Response, error) {
			if closed || box == nil || tag == "" {
				return nil, blockcheck.ErrNoTransfer
			}
			tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true,
				DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return box.Dial(ctx, tag, addr) }}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "block check transfer request")
			}
			resp, err := tr.RoundTrip(req)
			if err != nil && t.boxGone(box) {
				// Туннель закрыли или перезапустили во время проверки: это не итог сети, а нечем передавать.
				return nil, blockcheck.ErrNoTransfer
			}
			return resp, err
		},
		Label: blockcheck.Label,
	}
	dns := make(chan string, 1)
	go func() { dns <- t.checkDNS(ctx, host, e.server.Addr()) }()
	rep, err := blockcheck.Run(ctx, target.Target, o, env)
	if err != nil {
		return BlockCheckResult{}, err
	}
	out := BlockCheckResult{Report: rep, Key: key, DNS: <-dns, Affected: affected(rep.Verdict, target, all)}
	t.p.Log(engine.LevelInfo, fmt.Sprintf("block check %s profile=%s %s dns=%s affected=%d", key, e.Profile, rep, out.DNS, len(out.Affected)))
	return out, nil
}

// boxGone — sing-box, через который шла проверка 6, уже не работает (туннель закрыт или перезапущен).
func (t *Tunnel) boxGone(b *singbox.Box) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed || t.box != b
}

// checkDNS — имя входа через DNS сети телефона (мимо туннеля): в тот ли адрес, что при запуске.
func (t *Tunnel) checkDNS(ctx context.Context, host string, used netip.Addr) string {
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return DNSNotNeeded
	}
	ctx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	defer cancel()
	addrs, err := t.p.Resolve(ctx, host)
	if err != nil {
		t.p.Log(engine.LevelInfo, "block check dns: "+redact.Line(err.Error()))
		return DNSFailed
	}
	for _, a := range addrs {
		if a.Unmap() == used.Unmap() {
			return DNSOK
		}
	}
	return DNSChanged
}

// otherZone — «<метка>.<зона>» другой зоны той же ноды (вход от панели с именем в другой зоне); "" — нет.
func otherZone(t blockTarget, all []blockTarget) string {
	if t.Class != blockcheck.ClassPanelTLS {
		return ""
	}
	_, zone, _ := blockcheck.SplitPanelName(t.ServerName)
	for _, x := range all {
		if x.node != t.node || x.Class != blockcheck.ClassPanelTLS {
			continue
		}
		if l, z, _ := blockcheck.SplitPanelName(x.ServerName); z != zone {
			return l + "." + z
		}
	}
	return ""
}

// affected — входы, которых касается вывод (сам вход — всегда): «IP или порт» и «замедление» — тот же IP и
// транспорт; «одно имя» — то же имя; «метка ноды» — та же метка и зона; «зона по SNI» — та же зона; «протокол узнан
// и оборван» — тот же профиль на любой ноде (DPI узнаёт протокол по поведению, а не по адресу или имени).
func affected(verdict string, t blockTarget, all []blockTarget) []string {
	label, zone, _ := blockcheck.SplitPanelName(t.ServerName)
	match := func(x blockTarget) bool {
		xl, xz, ok := blockcheck.SplitPanelName(x.ServerName)
		switch verdict {
		case blockcheck.VerdictIPPort, blockcheck.VerdictThrottling:
			return x.Server.Addr() == t.Server.Addr() && x.udp() == t.udp()
		case blockcheck.VerdictOneName:
			return t.ServerName != "" && x.ServerName == t.ServerName
		case blockcheck.VerdictNodeLabel:
			return ok && xl == label && xz == zone
		case blockcheck.VerdictSNIZone:
			return ok && xz == zone
		case blockcheck.VerdictProtocolReset:
			return t.profile != "" && x.profile == t.profile
		}
		return false
	}
	out := []string{t.key}
	for _, x := range all {
		if x.key != t.key && match(x) {
			out = append(out, x.key)
		}
	}
	return out
}

// protectControl — VpnService.protect для сокета проверки до connect/bind. Не удалось — соединение не открывается
// (иначе проверка ушла бы в TUN): ошибка protect_failed прерывает весь набор проверок.
func protectControl(p engine.Protector) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var ok bool
		if err := c.Control(func(fd uintptr) { ok = p.Protect(fd) }); err != nil {
			return coreerr.Wrap(coreerr.ProtectFailed, err, "block check socket: raw control")
		}
		if !ok {
			return coreerr.New(coreerr.ProtectFailed, "block check socket: VpnService.protect returned false")
		}
		return nil
	}
}
