//go:build windows

package firewall

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Тесты WFP меняют фильтры машины: идут только с TAYRA_WINDOWS_WFP_TEST=1 (CI windows.yml, раннер одноразовый) и с
// администратором. Ни один не ставит блок для всего: объекты — со своими тестовыми GUID (не службы), блок — только для
// сокетов тестового процесса к одному порту loopback, полный набор правил kill switch — в отменённой транзакции (WFP
// проверяет каждый фильтр, сеть раннера не меняется).
func setup(t *testing.T) *Firewall {
	t.Helper()
	if os.Getenv("TAYRA_WINDOWS_WFP_TEST") != "1" {
		t.Skip("TAYRA_WINDOWS_WFP_TEST is not 1: the test adds WFP objects on this machine")
	}
	prov, sub := ProviderKey, SublayerKey
	var err error
	if ProviderKey, err = windows.GenerateGUID(); err != nil {
		t.Fatal(err)
	}
	if SublayerKey, err = windows.GenerateGUID(); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Remove(); err != nil {
			t.Errorf("remove: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		ProviderKey, SublayerKey = prov, sub
	})
	return f
}

// TestRulesAcceptedByWFP — каждый фильтр kill switch (оба набора: только входы нод и «служба куда угодно»), WFP принимает
// при добавлении; транзакция отменяется — фильтры не вступают в силу.
func TestRulesAcceptedByWFP(t *testing.T) {
	f := setup(t)
	f.dry = true
	// Уборка setup (Remove) — настоящая транзакция: отменённая вернула бы errDryRun. defer идёт раньше t.Cleanup.
	defer func() { f.dry = false }()
	lo, err := InterfaceLUID(1)
	if err != nil {
		t.Logf("loopback luid: %v (tun filter checked with a made-up luid)", err)
		lo = 0x0018000000000001
	}
	r := Rules{TunLUID: lo, Nodes: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")},
		LAN: true, Exclude: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}}
	if _, err := f.Apply(r); !errors.Is(err, errDryRun) {
		t.Fatalf("rules are not accepted by wfp: %v", err)
	}
	r.ServiceAnywhere, r.TunLUID, r.LAN = true, 0, false
	if _, err := f.Apply(r); !errors.Is(err, errDryRun) {
		t.Fatalf("rules (service anywhere, no tun) are not accepted by wfp: %v", err)
	}
	installed, n, err := f.State()
	if err != nil || installed || n != 0 {
		t.Errorf("after aborted transactions: installed %t, %d filters, %v", installed, n, err)
	}
	t.Logf("kill switch filters accepted by wfp; service sockets matched by %s", f.Who)
}

// TestBlockOwnSocket — объекты службы ставятся, перечисляются и снимаются; блок по app id действует: сокет тестового
// процесса к порту loopback закрыт, пока фильтр стоит, и снова открыт после Remove.
func TestBlockOwnSocket(t *testing.T) {
	f := setup(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ap := netip.MustParseAddrPort(l.Addr().String())
	dial := func() error {
		c, err := net.DialTimeout("tcp4", ap.String(), 3*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("before the filter: %v", err)
	}
	err = f.transaction(func() error {
		if err := f.ensureObjects(); err != nil {
			return err
		}
		b := &builder{f: f}
		conds := append(f.serviceConds(b), b.remote(netip.PrefixFrom(ap.Addr(), 32)), b.u16(cFWPM_CONDITION_IP_REMOTE_PORT, ap.Port()))
		b.add("test: block the test process to one loopback port", layers4[:1], conds, false, weightService, false)
		return b.err
	})
	if err != nil {
		t.Fatal(err)
	}
	installed, n, err := f.State()
	if err != nil || !installed || n != 1 {
		t.Fatalf("state: installed %t, %d filters, %v", installed, n, err)
	}
	if err := dial(); err == nil {
		exe, eerr := os.Executable()
		long, lerr := longPath(exe)
		t.Fatalf("the blocked socket connected (exe %q %v, long path %q %v, matched by %s)", exe, eerr, long, lerr, f.Who)
	} else {
		t.Logf("blocked as expected: %v", err)
	}
	if err := f.Remove(); err != nil {
		t.Fatal(err)
	}
	installed, n, err = f.State()
	if err != nil || installed || n != 0 {
		t.Fatalf("after remove: installed %t, %d filters, %v", installed, n, err)
	}
	if err := dial(); err != nil {
		t.Fatalf("after remove: %v", err)
	}
}

// TestFilterLayout — то, что читает ownFilters из ответа FwpmFilterEnum0, лежит по смещениям FWPM_FILTER0 (их сверяет и
// types_windows_test.go из wireguard-windows).
func TestFilterLayout(t *testing.T) {
	var fl wtFwpmFilter0
	if off := unsafe.Offsetof(fl.subLayerKey); off != wtFwpmFilter0_subLayerKey_Offset {
		t.Errorf("subLayerKey at %d", off)
	}
	if off := unsafe.Offsetof(fl.filterID); off != wtFwpmFilter0_filterID_Offset {
		t.Errorf("filterID at %d", off)
	}
}
