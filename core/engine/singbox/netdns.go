package singbox

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"

	mDNS "github.com/miekg/dns"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// TypeNetworkDNS — тип сервера DNS sing-box «DNS сети телефона под туннелем»: имена приложений «напрямую через Tayra»
// (Spec.Direct) разрешает служба Android через сеть под туннелем (Network.getAllByName — то же, чем ядро разрешает имена
// нод при запуске, tunnel.Platform.Resolve). Свой тип, потому что «local» sing-box на Android без libbox читал бы
// /etc/resolv.conf (его нет) и спрашивал бы 127.0.0.1, а «dhcp» в мобильной сети не работает.
const TypeNetworkDNS = "tayra-network"

// Параметры DNS сети телефона (docs/07-configuration.md, «Приложения мимо VPN: напрямую через Tayra»).
const (
	// NetworkDNSTimeout — сколько ждать ответа службы на одно имя: как tunnel.ResolveTimeout (5 с) — с запасом на
	// медленный DNS мобильной сети. Не ответила — SERVFAIL приложению (строка журнала — networkDNS.miss).
	NetworkDNSTimeout = 5 * time.Second
	// NetworkDNSTTL — TTL ответа, с. Network.getAllByName TTL записи не сообщает; 60 с — коротко, чтобы смена адресов
	// сайта и смена сети (Wi-Fi ↔ мобильная) быстро доходили до приложения, и достаточно, чтобы не спрашивать каждое
	// соединение заново. Кэш DNS системы Android держит свой срок.
	NetworkDNSTTL = 60
)

// NetworkResolver — разрешение имени через DNS сети телефона мимо туннеля (служба Android; в тестах — заглушка).
type NetworkResolver interface {
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
}

type networkDNSKey struct{}

// networkDNSDeps — что серверу TypeNetworkDNS нужно от запуска (StartOptions.NetworkDNS и журнал службы).
type networkDNSDeps struct {
	r   NetworkResolver
	log engine.Logger
}

// NetworkDNSOptions — у сервера TypeNetworkDNS параметров нет: сеть и её DNS знает служба.
type NetworkDNSOptions struct{}

func registerNetworkDNS(d *dns.TransportRegistry) {
	dns.RegisterTransport[NetworkDNSOptions](d, TypeNetworkDNS, newNetworkDNS)
}

// networkDNS — adapter.DNSTransport поверх NetworkResolver. Отвечает только на A и AAAA (Network.getAllByName даёт
// только адреса): A — адреса IPv4 ответа, AAAA — адреса IPv6 (правила конфига AAAA этим приложениям не пропускают —
// Config, «AAAA нет»), остальные типы (HTTPS, TXT, MX…) — пустой NOERROR: записей этого типа приложение не получает,
// а запрос не уходит мимо сети. Ошибка службы — SERVFAIL. Обе ситуации — в журнал: первая и каждая сотая.
type networkDNS struct {
	dns.TransportAdapter
	deps   networkDNSDeps
	misses atomic.Int64
	others atomic.Int64
}

func newNetworkDNS(ctx context.Context, _ log.ContextLogger, tag string, _ NetworkDNSOptions) (adapter.DNSTransport, error) {
	deps, _ := ctx.Value(networkDNSKey{}).(networkDNSDeps) //nolint:errcheck // нет значения — deps пустой, ошибка ниже
	if deps.r == nil || deps.log == nil {
		return nil, fmt.Errorf("dns server %s: no network resolver (StartOptions.NetworkDNS)", tag)
	}
	return &networkDNS{TransportAdapter: dns.NewTransportAdapter(TypeNetworkDNS, tag, nil), deps: deps}, nil
}

func (t *networkDNS) Start(adapter.StartStage, *adapter.Scope) error { return nil }

// Reset — соединений нет: каждое имя — вызов службы.
func (t *networkDNS) Reset() {}

func (t *networkDNS) Exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	resp := new(mDNS.Msg)
	resp.SetReply(m)
	resp.RecursionAvailable = true
	if len(m.Question) != 1 {
		resp.Rcode = mDNS.RcodeFormatError
		return resp, nil
	}
	q := m.Question[0]
	if q.Qtype != mDNS.TypeA && q.Qtype != mDNS.TypeAAAA {
		if n := t.others.Add(1); n == 1 || n%100 == 0 {
			t.deps.log.Log(engine.LevelInfo, fmt.Sprintf("network dns: query type %s answered with no records (%d time(s)): "+
				"the phone network resolver gives only addresses", mDNS.TypeToString[q.Qtype], n))
		}
		return resp, nil
	}
	ctx, cancel := context.WithTimeout(ctx, NetworkDNSTimeout)
	defer cancel()
	addrs, err := t.deps.r.Resolve(ctx, strings.TrimSuffix(q.Name, "."))
	if err != nil {
		if n := t.misses.Add(1); n == 1 || n%100 == 0 {
			t.deps.log.Log(engine.LevelWarn, fmt.Sprintf("network dns: a name of an app directly through tayra is not "+
				"resolved (%d time(s)), the app gets servfail: %s", n, redact.Line(err.Error())))
		}
		resp.Rcode = mDNS.RcodeServerFailure
		return resp, nil
	}
	hdr := mDNS.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: mDNS.ClassINET, Ttl: NetworkDNSTTL}
	for _, a := range addrs {
		a = a.Unmap()
		switch {
		case q.Qtype == mDNS.TypeA && a.Is4():
			resp.Answer = append(resp.Answer, &mDNS.A{Hdr: hdr, A: a.AsSlice()})
		case q.Qtype == mDNS.TypeAAAA && a.Is6():
			resp.Answer = append(resp.Answer, &mDNS.AAAA{Hdr: hdr, AAAA: a.AsSlice()})
		}
	}
	return resp, nil
}

func (t *networkDNS) ExchangeAsync(ctx context.Context, m *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() {
		resp, err := t.Exchange(ctx, m)
		callback(resp, err)
	}()
}
