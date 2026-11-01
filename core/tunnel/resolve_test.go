package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// slowDNS — DNS сети телефона, который отвечает на каждое имя через [delay]; имя из [fail] — отказ, из [hang] — не
// отвечает, пока не кончится срок.
type slowDNS struct {
	delay time.Duration
	fail  map[string]bool
	hang  map[string]bool

	mu   sync.Mutex
	logs []string
}

func (p *slowDNS) Protect(uintptr) bool { return true }

func (p *slowDNS) Log(level, m string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logs = append(p.logs, level+" "+m)
}

func (p *slowDNS) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.hang[host] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(p.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if p.fail[host] {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

// TestResolveAllAtOnce — имена нод разрешаются одновременно: шесть имён по 300 мс — около 300 мс, а не 1,8 с (полевой
// отчёт 0.1.5: 20 с без строк в журнале между «connect requested» и планом TUN). IP-адреса ленты DNS не ждут; итог —
// строкой до и после, без имён и адресов.
func TestResolveAllAtOnce(t *testing.T) {
	p := &slowDNS{delay: 300 * time.Millisecond, fail: map[string]bool{"bad.example": true}}
	hosts := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "bad.example", "198.51.100.7"}
	start := time.Now()
	ok, failed := resolveAll(context.Background(), p, hosts)
	took := time.Since(start)
	if took > time.Second {
		t.Fatalf("resolve took %v: the names must be resolved at once", took)
	}
	if len(ok) != 6 || len(failed) != 1 || failed["bad.example"] == nil {
		t.Fatalf("resolved %v failed %v", ok, failed)
	}
	if ok["198.51.100.7"] != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("an IP of the feed must be taken as is: %v", ok)
	}
	logs := strings.Join(p.logs, "\n")
	if !strings.Contains(logs, "resolving 6 node name(s) at once") || !strings.Contains(logs, "warn tunnel start: 5 of 6 node name(s) resolved in") {
		t.Fatalf("logs:\n%s", logs)
	}
	if strings.Contains(logs, "example") || strings.Contains(logs, "192.0.2.1") {
		t.Fatalf("names or addresses in the log:\n%s", logs)
	}
}

// TestResolveAllTimeout — имя, на которое DNS не отвечает, ждётся не дольше ResolveTimeout, и только оно; остальные
// разрешаются.
func TestResolveAllTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits ResolveTimeout")
	}
	p := &slowDNS{delay: 10 * time.Millisecond, hang: map[string]bool{"hang.example": true}}
	start := time.Now()
	ok, failed := resolveAll(context.Background(), p, []string{"hang.example", "a.example", "b.example"})
	took := time.Since(start)
	if took < ResolveTimeout || took > ResolveTimeout+2*time.Second {
		t.Fatalf("took %v, want about ResolveTimeout %v", took, ResolveTimeout)
	}
	if len(ok) != 2 || failed["hang.example"] == nil {
		t.Fatalf("resolved %v failed %v", ok, failed)
	}
}
