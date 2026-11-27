//go:build windows

package winnet

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

// physical — первый работающий интерфейс не loopback с IPv4 (на раннере CI — Ethernet).
func physical(t *testing.T) int {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				return i.Index
			}
		}
	}
	t.Skip("no interface with IPv4 besides loopback")
	return 0
}

func socket(t *testing.T, family, typ int, v6only int) windows.Handle {
	t.Helper()
	s, err := windows.Socket(family, typ, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := windows.Closesocket(s); err != nil {
			t.Errorf("close socket: %v", err)
		}
	})
	if family == windows.AF_INET6 {
		if err := windows.SetsockoptInt(s, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, v6only); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func unicastIF(t *testing.T, s windows.Handle, level int) int {
	t.Helper()
	v, err := windows.GetsockoptInt(s, level, ipUnicastIF)
	if err != nil {
		t.Fatal(err)
	}
	if level == windows.IPPROTO_IP && v > 0xFFFF {
		// IP_UNICAST_IF ставится в сетевом порядке байт; getsockopt может вернуть его так же — тогда переставить.
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		return int(binary.BigEndian.Uint32(b[:]))
	}
	return v
}

// TestBindSocketByFamily — привязка по семейству сокета (полевой журнал 0.9.3: сокет с двумя семействами считался
// привязанным по одному IP_UNICAST_IF, а его IPv6 шёл в TUN по кругу): IPv4 — IP_UNICAST_IF; IPv6 — IPV6_UNICAST_IF,
// без него — ошибка; два семейства — оба, а если у интерфейса нет IPv6 — IPv6 сокета закрыт привязкой к loopback.
func TestBindSocketByFamily(t *testing.T) {
	phys := physical(t)
	lo, err := loopbackIndex()
	if err != nil {
		t.Fatal(err)
	}
	s4 := socket(t, windows.AF_INET, windows.SOCK_STREAM, 0)
	if closed, err := BindSocket(s4, phys); err != nil || closed || unicastIF(t, s4, windows.IPPROTO_IP) != phys {
		t.Fatalf("ipv4: closed %t, err %v, IP_UNICAST_IF %d (index %d)", closed, err, unicastIF(t, s4, windows.IPPROTO_IP), phys)
	}
	dual := socket(t, windows.AF_INET6, windows.SOCK_DGRAM, 0)
	if closed, err := BindSocket(dual, phys); err != nil || closed {
		t.Fatalf("dual-stack: closed %t, err %v", closed, err)
	}
	if unicastIF(t, dual, windows.IPPROTO_IP) != phys || unicastIF(t, dual, windows.IPPROTO_IPV6) != phys {
		t.Fatal("dual-stack socket is not bound for both families")
	}

	// У интерфейса нет IPv6 (IPV6_UNICAST_IF отказывает, как при выключенном IPv6 адаптера).
	orig := bind6
	t.Cleanup(func() { bind6 = orig })
	bind6 = func(s windows.Handle, index int) error {
		if index == phys {
			return windows.WSAEADDRNOTAVAIL
		}
		return orig(s, index)
	}
	dual2 := socket(t, windows.AF_INET6, windows.SOCK_STREAM, 0)
	closed, err := BindSocket(dual2, phys)
	if err != nil || !closed {
		t.Fatalf("dual-stack without ipv6: closed %t, err %v", closed, err)
	}
	if unicastIF(t, dual2, windows.IPPROTO_IP) != phys || unicastIF(t, dual2, windows.IPPROTO_IPV6) != lo {
		t.Fatal("ipv6 of the dual-stack socket is not closed on loopback")
	}
	v6 := socket(t, windows.AF_INET6, windows.SOCK_STREAM, 1)
	if _, err := BindSocket(v6, phys); !errors.Is(err, windows.WSAEADDRNOTAVAIL) {
		t.Fatalf("ipv6-only without ipv6: %v", err)
	}

	// Protect: успех и закрытый IPv6 — строкой журнала, счёт привязанных растёт.
	var lines []string
	p := NewFixedProtector(Interface{Name: "test", Index: phys}, logFunc(func(_, m string) { lines = append(lines, m) }))
	if !p.Protect(uintptr(socket(t, windows.AF_INET6, windows.SOCK_DGRAM, 0))) || p.Count() != 1 || len(lines) != 1 {
		t.Fatalf("protect: count %d, log %v", p.Count(), lines)
	}
	if p.Protect(uintptr(socket(t, windows.AF_INET6, windows.SOCK_STREAM, 1))) || p.Count() != 1 {
		t.Fatal("ipv6-only socket without ipv6 is protected")
	}
}

type logFunc func(level, message string)

func (f logFunc) Log(level, message string) { f(level, message) }
