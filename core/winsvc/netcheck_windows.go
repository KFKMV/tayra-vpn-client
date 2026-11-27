//go:build windows

package winsvc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kfkmv/android-vpn-client/core/winnet"
	"github.com/kfkmv/android-vpn-client/core/winsvc/firewall"
)

// systemProbes — шаги проверки сети мимо туннеля на Windows (netcheck.go): маршрут — монитор сети службы, DNS и TCP —
// как у любой программы компьютера (DNS системы, обычный сокет без привязки к интерфейсу: VPN не подключён, TUN нет),
// ICMP — IcmpSendEcho (iphlpapi.dll), чужие фильтры — firewall.ForeignConnectBlocks.
type systemProbes struct {
	mon *winnet.Monitor
}

var _ DirectProbes = systemProbes{}

func (p systemProbes) Route() (string, bool) {
	i, ok := p.mon.Default()
	return i.Name, ok
}

func (systemProbes) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (systemProbes) Dial(ctx context.Context, addr netip.AddrPort) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return err
	}
	c.Close() //nolint:errcheck // соединение открылось — это и проверялось; данных не было, ошибка закрытия ничего не меняет
	return nil
}

func (systemProbes) Blockers() ([]Blocker, error) {
	list, err := firewall.ForeignConnectBlocks()
	out := make([]Blocker, 0, len(list))
	for _, b := range list {
		out = append(out, Blocker{Name: b.Name, Filters: b.Filters})
	}
	return out, err
}

var (
	modiphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modiphlpapi.NewProc("IcmpSendEcho")
)

// Коды IP_STATUS (ipexport.h), которые различает ICMP проверки.
const (
	ipSuccess     = 0
	ipReqTimedOut = 11010
)

// icmpReplyStatusOffset — смещение поля Status в ICMP_ECHO_REPLY (после Address, uint32) на 32 и 64 битах.
const icmpReplyStatusOffset = 4

// Ping — ICMP echo (IcmpSendEcho: блокирующий вызов со сроком, не дольше срока ctx). Только IPv4.
func (systemProbes) Ping(ctx context.Context, addr netip.Addr) error {
	if !addr.Is4() {
		return errors.New("icmp: only ipv4")
	}
	timeout := DirectPingTimeout
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
	}
	if timeout <= 0 {
		return fmt.Errorf("icmp: %w", context.DeadlineExceeded)
	}
	for _, p := range []*windows.LazyProc{procIcmpCreateFile, procIcmpCloseHandle, procIcmpSendEcho} {
		if err := p.Find(); err != nil {
			return fmt.Errorf("icmp: %w", err)
		}
	}
	h, _, err := procIcmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return fmt.Errorf("icmp: IcmpCreateFile: %w", err)
	}
	defer procIcmpCloseHandle.Call(h) //nolint:errcheck // дескриптор ICMP только посылал запрос; ошибка закрытия ничего не меняет
	a := addr.As4()
	dst := binary.LittleEndian.Uint32(a[:]) // IPAddr — байты адреса в порядке сети
	data := []byte("tayra direct network check")
	reply := make([]byte, 256) // ICMP_ECHO_REPLY (40 байт на 64 битах) + данные + 8 байт ICMP с запасом
	n, _, err := procIcmpSendEcho.Call(h, uintptr(dst), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout.Milliseconds()))
	if n == 0 {
		var en windows.Errno
		if errors.As(err, &en) && en == ipReqTimedOut {
			return fmt.Errorf("icmp: %w", context.DeadlineExceeded)
		}
		return fmt.Errorf("icmp: IcmpSendEcho: %w", err)
	}
	if st := binary.LittleEndian.Uint32(reply[icmpReplyStatusOffset:]); st != ipSuccess {
		if st == ipReqTimedOut {
			return fmt.Errorf("icmp: %w", context.DeadlineExceeded)
		}
		return fmt.Errorf("icmp: reply status %d", st)
	}
	return nil
}
