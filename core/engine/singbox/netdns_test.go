package singbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	mDNS "github.com/miekg/dns"
)

type fakeResolver struct {
	addrs []netip.Addr
	err   error
	asked []string
}

func (r *fakeResolver) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	return r.addrs, r.err
}

type memLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *memLog) Log(level, message string) {
	l.mu.Lock()
	l.lines = append(l.lines, level+" "+message)
	l.mu.Unlock()
}

// DNS сети телефона для приложений «напрямую через Tayra»: A и AAAA — адреса своего семейства из ответа службы (TTL
// NetworkDNSTTL), остальные типы — пустой NOERROR, ошибка службы — SERVFAIL; оба случая — в журнал без имён.
func TestNetworkDNS(t *testing.T) {
	r := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.7"), netip.MustParseAddr("2001:db8::7")}}
	log := &memLog{}
	ctx := context.WithValue(context.Background(), networkDNSKey{}, networkDNSDeps{r: r, log: log})
	tr, err := newNetworkDNS(ctx, nil, TagNetworkDNS, NetworkDNSOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(qtype uint16) *mDNS.Msg {
		t.Helper()
		m := new(mDNS.Msg)
		m.SetQuestion("bank.example.kz.", qtype)
		resp, err := tr.Exchange(context.Background(), m)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if a := ask(mDNS.TypeA); a.Rcode != mDNS.RcodeSuccess || len(a.Answer) != 1 || a.Answer[0].(*mDNS.A).A.String() != "192.0.2.7" ||
		a.Answer[0].Header().Ttl != NetworkDNSTTL || r.asked[0] != "bank.example.kz" {
		t.Fatalf("A: %v (asked %v)", a, r.asked)
	}
	if a := ask(mDNS.TypeAAAA); len(a.Answer) != 1 || a.Answer[0].(*mDNS.AAAA).AAAA.String() != "2001:db8::7" {
		t.Fatalf("AAAA: %v", a)
	}
	if a := ask(mDNS.TypeHTTPS); a.Rcode != mDNS.RcodeSuccess || len(a.Answer) != 0 || len(r.asked) != 2 {
		t.Fatalf("HTTPS: %v (asked %v)", a, r.asked)
	}
	r.err = errors.New("unknown host bank.example.kz")
	if a := ask(mDNS.TypeA); a.Rcode != mDNS.RcodeServerFailure {
		t.Fatalf("resolver error: %v", a)
	}
	all := strings.Join(log.lines, "\n")
	if !strings.Contains(all, "query type HTTPS answered with no records") || !strings.Contains(all, "is not resolved") ||
		strings.Contains(all, "bank.example") {
		t.Fatalf("journal: %s", all)
	}
	if _, err := newNetworkDNS(context.Background(), nil, TagNetworkDNS, NetworkDNSOptions{}); err == nil {
		t.Fatal("network dns without a resolver must not be created")
	}
}
