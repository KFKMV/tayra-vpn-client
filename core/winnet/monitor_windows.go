//go:build windows

package winnet

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/x/list"
	"golang.org/x/sys/windows"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Interface — сеть мимо TUN: интерфейс маршрута по умолчанию с наименьшей метрикой, кроме виртуальных (Wintun туннеля
// и других VPN) и loopback (правило sing-tun, monitor_windows.go: checkUpdate). Name — псевдоним интерфейса («Ethernet»,
// «Wi-Fi»): в журнал службы он идёт, адресов в нём нет.
type Interface struct {
	Name  string
	Index int
}

// Monitor — сеть мимо TUN и её смена: маршруты и интерфейсы Windows (NotifyRouteChange2, NotifyIpInterfaceChange и
// ключи DNS в реестре — tun.NewNetworkUpdateMonitor), решение «какой интерфейс по умолчанию» — tun.DefaultInterfaceMonitor.
// Один на службу: им пользуются Protector, Resolve и автомат подключения (смена сети — переподключение).
type Monitor struct {
	log     engine.Logger
	network tun.NetworkUpdateMonitor
	def     tun.DefaultInterfaceMonitor

	mu  sync.Mutex
	cbs list.List[func(Interface, bool)]
	el  *list.Element[tun.DefaultInterfaceUpdateCallback]
}

// NewMonitor — монитор запущен: первое решение о сети по умолчанию уже принято (или известно, что её нет).
func NewMonitor(log engine.Logger) (*Monitor, error) {
	sl := singLogger{l: log}
	nm, err := tun.NewNetworkUpdateMonitor(sl)
	if err != nil {
		return nil, fmt.Errorf("network update monitor: %w", err)
	}
	def, err := tun.NewDefaultInterfaceMonitor(nm, sl, tun.DefaultInterfaceMonitorOptions{InterfaceFinder: control.NewDefaultInterfaceFinder()})
	if err != nil {
		return nil, fmt.Errorf("default interface monitor: %w", err)
	}
	m := &Monitor{log: log, network: nm, def: def}
	if err := nm.Start(); err != nil {
		return nil, fmt.Errorf("start network update monitor: %w", err)
	}
	m.el = def.RegisterCallback(m.changed)
	if err := def.Start(); err != nil {
		return nil, errors.Join(fmt.Errorf("start default interface monitor: %w", err), nm.Close())
	}
	if i, ok := m.Default(); ok {
		log.Log(engine.LevelInfo, fmt.Sprintf("network outside the tunnel: %s (index %d)", i.Name, i.Index))
	} else {
		log.Log(engine.LevelWarn, "network outside the tunnel: no default route yet")
	}
	return m, nil
}

// Default — текущая сеть мимо TUN; false — маршрута по умолчанию нет (нет сети).
func (m *Monitor) Default() (Interface, bool) {
	i := m.def.DefaultInterface()
	if i == nil {
		return Interface{}, false
	}
	return Interface{Name: i.Name, Index: i.Index}, true
}

// OnChange — f при каждой смене сети по умолчанию (ok false — сети нет); вызывается из потока монитора, f не должна
// долго блокировать. Отменить — вызвать возвращённую функцию.
func (m *Monitor) OnChange(f func(i Interface, ok bool)) (cancel func()) {
	m.mu.Lock()
	e := m.cbs.PushBack(f)
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		m.cbs.Remove(e)
		m.mu.Unlock()
	}
}

func (m *Monitor) changed(i *control.Interface, _ int) {
	var cur Interface
	ok := i != nil
	if ok {
		cur = Interface{Name: i.Name, Index: i.Index}
		m.log.Log(engine.LevelInfo, fmt.Sprintf("network outside the tunnel changed: %s (index %d)", cur.Name, cur.Index))
	} else {
		m.log.Log(engine.LevelWarn, "network outside the tunnel lost: no default route")
	}
	m.mu.Lock()
	cbs := m.cbs.Array()
	m.mu.Unlock()
	for _, f := range cbs {
		f(cur, ok)
	}
}

// Close — остановить монитор.
func (m *Monitor) Close() error {
	m.def.UnregisterCallback(m.el)
	return errors.Join(m.def.Close(), m.network.Close())
}

// DNSServers — серверы DNS интерфейса index (GetAdaptersAddresses): IPv4 и IPv6, link-local — с зоной интерфейса.
func DNSServers(index int) ([]netip.Addr, error) {
	size := uint32(15 << 10)
	for range 3 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafePointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|
			windows.GAA_FLAG_SKIP_FRIENDLY_NAME, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
		for a := first; a != nil; a = a.Next {
			if int(a.IfIndex) != index && int(a.Ipv6IfIndex) != index {
				continue
			}
			var out []netip.Addr
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				ip, ok := netip.AddrFromSlice(d.Address.IP())
				if !ok {
					continue
				}
				ip = ip.Unmap()
				if ip.Is6() && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
					ip = ip.WithZone(strconv.Itoa(index))
				}
				out = append(out, ip)
			}
			return out, nil
		}
		return nil, fmt.Errorf("interface %d is not in the adapter list", index)
	}
	return nil, errors.New("GetAdaptersAddresses: the adapter list keeps growing")
}

// singLogger — журнал службы для монитора sing-tun (строки — через redact: в ошибках Windows бывают адреса).
type singLogger struct{ l engine.Logger }

func (s singLogger) put(level string, args []any) {
	s.l.Log(level, "network monitor: "+redact.Line(fmt.Sprint(args...)))
}

func (s singLogger) Trace(...any)      {}
func (s singLogger) Debug(args ...any) { s.put(engine.LevelDebug, args) }
func (s singLogger) Info(args ...any)  { s.put(engine.LevelInfo, args) }
func (s singLogger) Warn(args ...any)  { s.put(engine.LevelWarn, args) }
func (s singLogger) Error(args ...any) { s.put(engine.LevelError, args) }
func (s singLogger) Fatal(args ...any) { s.put(engine.LevelError, args) }
func (s singLogger) Panic(args ...any) { s.put(engine.LevelError, args) }

// Log — строка журнала службы (для тех, у кого есть только монитор).
func (m *Monitor) Log(level, message string) { m.log.Log(level, message) }
