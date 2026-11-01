package singbox

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type fakeOwner struct {
	pkgs []string
	err  error
	got  []netip.AddrPort
	net  string
}

func (f *fakeOwner) ConnectionOwner(network string, src, dst netip.AddrPort) ([]string, error) {
	f.net, f.got = network, []netip.AddrPort{src, dst}
	return f.pkgs, f.err
}

type lines []string

func (l *lines) Log(level, m string) { *l = append(*l, level+" "+m) }

// TestFindConnectionOwner — владелец ищется у платформы, только когда он нужен (есть «Без интернета»); пакеты — в
// AndroidPackageNames для правила package_name; не нашёлся — ошибка и строка журнала: первая и каждая сотая.
func TestFindConnectionOwner(t *testing.T) {
	if (&platform{}).UsePlatformConnectionOwnerFinder() {
		t.Fatal("no blocked apps — no owner lookups")
	}
	o := &fakeOwner{pkgs: []string{"org.example.game"}}
	var l lines
	p := &platform{owner: o, log: &l}
	if !p.UsePlatformConnectionOwnerFinder() {
		t.Fatal("owner finder must be used")
	}
	r := &adapter.FindConnectionOwnerRequest{IpProtocol: ipProtoUDP, SourceAddress: "172.19.0.1", SourcePort: 4000,
		DestinationAddress: "1.1.1.1", DestinationPort: 53}
	c, err := p.FindConnectionOwner(r)
	if err != nil || !slices.Equal(c.AndroidPackageNames, []string{"org.example.game"}) || o.net != "udp" ||
		o.got[0] != netip.MustParseAddrPort("172.19.0.1:4000") || o.got[1] != netip.MustParseAddrPort("1.1.1.1:53") {
		t.Fatalf("owner: %+v %v %v %v", c, err, o.net, o.got)
	}
	o.pkgs, o.err = nil, errors.New("uid -1 at 1.1.1.1")
	for range 100 {
		if _, err := p.FindConnectionOwner(r); err == nil {
			t.Fatal("not found must be an error")
		}
	}
	if len(l) != 2 || !strings.Contains(l[0], "connection owner not found (1 time(s))") || !strings.Contains(l[1], "(100 time(s))") ||
		strings.Contains(strings.Join(l, " "), "1.1.1.1") {
		t.Fatalf("log: %q", l)
	}
	r.IpProtocol = 1
	if _, err := p.FindConnectionOwner(r); err == nil {
		t.Fatal("icmp has no owner")
	}
}
