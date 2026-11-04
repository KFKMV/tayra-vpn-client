package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// SystemProbeResult — итог проверки пути системы: сколько заняли запрос DNS адаптера TUN и HTTP-запрос через маршруты
// системы.
type SystemProbeResult struct {
	DNSMillis  int64 `json:"dns_millis"`
	HTTPMillis int64 `json:"http_millis"`
	Status     int   `json:"status"`
}

// SystemProbe — проверка пути системы (служба Windows, перед «подключено»; docs/08, «Проверка пути системы»): так, как
// это делает программа пользователя, а не замер входа (Probe набирает выход движка напрямую, мимо TUN, маршрутов и DNS
// системы). Сначала A-запрос имени адреса замера rawURL на DNS адаптера dns (172.19.0.2:53 — его перехватывает sing-box
// и разрешает DNS туннеля), затем HTTP GET на полученный IPv4 сокетом без привязки к интерфейсу: Windows ведёт его своими
// маршрутами в TUN, kill switch пускает его как трафик TUN, sing-box — по правилам ленты в выбранный вход. Удача — ответ
// 2xx; иначе system_path_failed с шагом (dns или http) и причиной. Адрес замера — IP, а не имя, — тоже ошибка: без имени
// DNS адаптера не проверить.
func SystemProbe(ctx context.Context, rawURL string, dns netip.AddrPort, timeout time.Duration) (SystemProbeResult, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return SystemProbeResult{}, coreerr.New(coreerr.TunnelOptionsInvalid, "system probe url must be http://name/…")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return SystemProbeResult{}, coreerr.New(coreerr.TunnelOptionsInvalid, "system probe url must name a host, not an IP address")
	}
	if !dns.IsValid() || timeout <= 0 {
		return SystemProbeResult{}, coreerr.New(coreerr.TunnelOptionsInvalid, "system probe dns %v, timeout %v", dns, timeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var r SystemProbeResult
	start := time.Now()
	ip, err := systemLookup(ctx, dns, u.Hostname())
	r.DNSMillis = time.Since(start).Milliseconds()
	if err != nil {
		return r, coreerr.Wrap(coreerr.SystemPathFailed, errors.New(redact.Line(err.Error())), "dns of the tun adapter (%d ms)", r.DNSMillis)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	target := net.JoinHostPort(ip.String(), port)
	// Сокет без Control: ни protect, ни IP_UNICAST_IF — путь выбирает Windows, как для любой программы.
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", target)
		}}
	defer tr.CloseIdleConnections()
	start = time.Now()
	res, err := roundTrip(ctx, tr, "system path", rawURL)
	r.HTTPMillis, r.Status = time.Since(start).Milliseconds(), res.Status
	if err != nil {
		return r, coreerr.Wrap(coreerr.SystemPathFailed, err, "http through the system routes (%d ms)", r.HTTPMillis)
	}
	return r, nil
}

// systemLookup — первый IPv4 имени host по ответу DNS-сервера dns (UDP, сокет без привязки к интерфейсу).
func systemLookup(ctx context.Context, dns netip.AddrPort, host string) (netip.Addr, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", dns.String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close() //nolint:errcheck // ответ уже прочитан или запрос уже провален; ошибка закрытия ничего не меняет
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return netip.Addr{}, err
		}
	}
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(host), mdns.TypeA)
	m.RecursionDesired = true
	c := &mdns.Conn{Conn: conn}
	if err := c.WriteMsg(m); err != nil {
		return netip.Addr{}, err
	}
	// Ответ с чужим номером (запоздавший) пропускается: ждём свой до срока.
	for {
		a, err := c.ReadMsg()
		if err != nil {
			return netip.Addr{}, fmt.Errorf("no answer: %w", err)
		}
		if a.Id != m.Id {
			continue
		}
		if a.Rcode != mdns.RcodeSuccess {
			return netip.Addr{}, fmt.Errorf("dns rcode %s", mdns.RcodeToString[a.Rcode])
		}
		for _, rr := range a.Answer {
			if x, ok := rr.(*mdns.A); ok {
				if ip, ok := netip.AddrFromSlice(x.A); ok {
					return ip.Unmap(), nil
				}
			}
		}
		return netip.Addr{}, errors.New("no A record in the answer (" + strconv.Itoa(len(a.Answer)) + " record(s))")
	}
}
