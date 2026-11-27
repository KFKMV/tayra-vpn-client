package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// DirectIPv6Probe — адрес проверки IPv6 сети мимо туннеля (Cloudflare 1.1.1.1 по IPv6, порт 443). Проверка — connect
// сокета UDP: система только ищет маршрут, пакет не уходит, и адрес ничего не получает. Подойдёт любой глобальный адрес
// IPv6; этот выбран как известный и всегда маршрутизируемый.
var DirectIPv6Probe = netip.MustParseAddrPort("[2606:4700:4700::1111]:443")

// DirectIPv6ProbeTimeout — срок проверки IPv6 мимо туннеля: connect UDP отвечает сразу (поиск маршрута), срок — только
// на случай зависшего protect.
const DirectIPv6ProbeTimeout = 2 * time.Second

// probeDirectIPv6 — есть ли у сети мимо туннеля путь IPv6: сокет UDP с двумя семействами (так Go набирает и TCP к
// адресу IPv6), защищённый тем же protect, что сокеты sing-box мимо VPN, соединяется с DirectIPv6Probe. Маршрута нет
// (Wi-Fi без IPv6: «network is unreachable», у Windows закрытый IPv6 сокета protect — WSAENETUNREACH) или protect не
// принялся — false и причина; это ровно тот отказ, который получил бы набор direct по IPv6. Адреса в причине нет.
func probeDirectIPv6(ctx context.Context, p engine.Protector) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, DirectIPv6ProbeTimeout)
	defer cancel()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var ok bool
		if err := c.Control(func(fd uintptr) { ok = p.Protect(fd) }); err != nil {
			return err
		}
		if !ok {
			return errors.New("the socket is not protected (no network outside the tunnel)")
		}
		return nil
	}}
	c, err := d.DialContext(ctx, "udp", DirectIPv6Probe.String())
	if err != nil {
		return false, redact.Line(err.Error())
	}
	if err := c.Close(); err != nil {
		// Сокет проверки ничего не отправил; ошибка закрытия на итог не влияет, но не теряется.
		return true, "close of the probe socket: " + redact.Line(err.Error())
	}
	return true, ""
}

// directIPv6Line — строка журнала об итоге проверки IPv6 мимо туннеля и о том, что из него следует для соединений IPv6.
func directIPv6Line(s singbox.Spec, why string) string {
	gate := singbox.IPv6Gate(s)
	what := map[string]string{
		singbox.GateOff: "ipv6 connections go by the routing rules, direct ones outside the tunnel over ipv6",
		singbox.GateAll: "the tunnel carries no ipv6: every ipv6 connection is refused at setup (tcp reset, icmp for udp), " +
			"apps use ipv4",
		singbox.GateDirectNetworks: "ipv6 connections to networks outside the vpn are refused at setup (tcp reset, icmp " +
			"for udp) so apps use ipv4 at once; other ipv6 goes through the vpn",
		singbox.GateExceptVPNNetworks: "sites outside the vpn go by name (or final direct), and a name is not known before " +
			"the connection: every ipv6 connection except networks through the vpn is refused at setup (tcp reset, icmp " +
			"for udp), apps use ipv4",
	}[gate]
	have := "none"
	if s.DirectIPv6 {
		have = "yes"
	}
	line := fmt.Sprintf("ipv6 outside the tunnel: %s; ipv6_gate=%s: %s", have, gate, what)
	if why != "" {
		line += " (" + why + ")"
	}
	return line
}

// checkDirectIPv6 — проверка IPv6 мимо туннеля (под t.mu): итог — в t.spec.DirectIPv6; true — шлюз IPv6 от этого
// изменился (конфиг sing-box нужно собрать заново).
func (t *Tunnel) checkDirectIPv6(ctx context.Context, when string) bool {
	ok, why := probeDirectIPv6(ctx, t.p)
	before := singbox.IPv6Gate(t.spec)
	was := t.spec.DirectIPv6
	t.spec.DirectIPv6 = ok
	after := singbox.IPv6Gate(t.spec)
	if was == ok {
		t.p.Log(engine.LevelDebug, fmt.Sprintf("ipv6 outside the tunnel (%s): unchanged (%t)", when, ok))
		return false
	}
	t.p.Log(engine.LevelInfo, when+": "+directIPv6Line(t.spec, why))
	return before != after
}

// CheckDirectIPv6 — сеть мимо туннеля могла смениться (служба Windows — при смене сети, до замера; Android — через
// SetNetwork): IPv6 мимо туннеля проверяется заново. Шлюз IPv6 от итога не меняется — ничего не перезапускается, false.
// Меняется — true: правила шлюза — часть конфига sing-box, и вызывающий перезапускает туннель (служба Windows — заново
// с kill switch, service.Machine.reconnect; строка журнала — у него). Проверка — это и запись нового итога: после
// перезапуска на той же ленте конфиг собирается уже по нему.
func (t *Tunnel) CheckDirectIPv6(ctx context.Context) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false, coreerr.New(coreerr.TunnelClosed, "tunnel is closed")
	}
	return t.checkDirectIPv6(ctx, "network changed"), nil
}

// restartBox — sing-box заново на той же копии TUN с текущим t.spec и входом sel (под t.mu): Select при смене IPv6
// входа и SetNetwork при смене шлюза IPv6.
func (t *Tunnel) restartBox(ctx context.Context, sel *entry) error {
	if t.box != nil {
		if err := t.box.Close(); err != nil {
			t.p.Log(engine.LevelWarn, "tunnel: close sing-box before restart: "+redact.Line(err.Error()))
		}
		t.box = nil
	}
	return t.startBox(ctx, sel)
}
