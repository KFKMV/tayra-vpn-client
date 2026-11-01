package singbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// NetworkInterface — сеть телефона под туннелем (Wi-Fi, мобильная): имя и индекс интерфейса из
// ConnectivityManager (LinkProperties.getInterfaceName, NetworkInterface.getIndex). sing-box спрашивает её у
// платформы, а не через netlink: на Android 11+ приложению netlink-маршруты недоступны.
type NetworkInterface struct {
	Name  string
	Index int
	// Type — wifi, cellular, ethernet или other (C.InterfaceType sing-box).
	Type string
}

func (n NetworkInterface) valid() error {
	if n.Name == "" || n.Index <= 0 {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "network interface name %q index %d", n.Name, n.Index)
	}
	if _, ok := interfaceTypes[n.Type]; !ok {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "network interface type %q", n.Type)
	}
	return nil
}

var interfaceTypes = map[string]C.InterfaceType{"wifi": C.InterfaceTypeWIFI, "cellular": C.InterfaceTypeCellular,
	"ethernet": C.InterfaceTypeEthernet, "other": C.InterfaceTypeOther}

// platform — adapter.PlatformInterface sing-box для службы Android (и для тестов на Linux): TUN по готовому
// дескриптору (platform_tunfd.go; на Windows TUN откроет сам sing-box через Wintun — этап W1, platform_windows.go), защита сокетов через Protector, сеть телефона — из службы. Всё, чего платформа не делает (уведомления,
// Wi-Fi, владелец соединения, оболочка, мосты), явно выключено: sing-box тогда не зовёт эти функции.
type platform struct {
	tunFD     int
	protector engine.Protector
	// owner — владелец соединения (только при «Без интернета» и приложениях «напрямую через Tayra», StartOptions.Owner);
	// nil — sing-box его не ищет.
	owner engine.OwnerFinder
	log   engine.Logger
	// ownerMisses — сколько раз владелец не нашёлся: такие соединения ни правило «Без интернета», ни «напрямую через
	// Tayra» не узнают, и они идут по остальным правилам (через VPN). Первая и каждая сотая — строка журнала.
	ownerMisses atomic.Int64

	mu       sync.Mutex
	iface    NetworkInterface
	tunAddrs []netip.Addr
	monitor  *monitor
}

var _ adapter.PlatformInterface = (*platform)(nil)

func (p *platform) Initialize(adapter.NetworkManager) error { return nil }

func (p *platform) UsePlatformAutoDetectInterfaceControl() bool { return true }

// AutoDetectInterfaceControl — каждый сокет sing-box наружу (direct, его собственные выходы, DNS) — через protect.
func (p *platform) AutoDetectInterfaceControl(fd int) error {
	if !p.protector.Protect(uintptr(fd)) {
		return coreerr.New(coreerr.ProtectFailed, "sing-box socket: VpnService.protect returned false")
	}
	return nil
}

func (p *platform) UsePlatformInterface() bool { return true }

func (p *platform) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }

func (p *platform) UsePlatformDefaultInterfaceMonitor() bool { return true }

func (p *platform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.monitor = &monitor{p: p}
	return p.monitor
}

func (p *platform) UsePlatformNetworkInterfaces() bool { return true }

func (p *platform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return []adapter.NetworkInterface{{Interface: p.iface.control(), Type: interfaceTypes[p.iface.Type]}}, nil
}

func (n NetworkInterface) control() control.Interface {
	return control.Interface{Index: n.Index, Name: n.Name, Flags: net.FlagUp | net.FlagRunning}
}

func (p *platform) UnderNetworkExtension() bool              { return false }
func (p *platform) NetworkExtensionIncludeAllNetworks() bool { return false }
func (p *platform) ClearDNSCache()                           {}
func (p *platform) RequestPermissionForWIFIState() error     { return nil }
func (p *platform) ReadWIFIState(context.Context) adapter.WIFIState {
	return adapter.WIFIState{}
}

// UsePlatformConnectionOwnerFinder — владельца соединения ищет платформа, только если есть правила по приложениям
// («Без интернета», «напрямую через Tayra»): иначе вызов на каждое соединение не нужен.
func (p *platform) UsePlatformConnectionOwnerFinder() bool { return p.owner != nil }

var errNotOnPlatform = errors.New("not provided by the tayra platform")

// Номера протоколов IP (IANA) в FindConnectionOwnerRequest.IpProtocol — свои константы, а не unix.IPPROTO_*: этот
// файл собирается и под Windows.
const (
	ipProtoTCP = 6
	ipProtoUDP = 17
)

// FindConnectionOwner — пакеты приложения-владельца соединения (правило package_name). Не нашёлся — ошибка (sing-box
// тогда не применяет правила по приложениям к этому соединению) и строка журнала: первая и каждая сотая.
func (p *platform) FindConnectionOwner(r *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	if p.owner == nil {
		return nil, errNotOnPlatform
	}
	network := map[int32]string{ipProtoTCP: "tcp", ipProtoUDP: "udp"}[r.IpProtocol]
	src, err1 := netip.ParseAddr(r.SourceAddress)
	dst, err2 := netip.ParseAddr(r.DestinationAddress)
	if network == "" || err1 != nil || err2 != nil {
		return nil, p.ownerMiss(fmt.Errorf("connection owner request: protocol %d or address is not valid", r.IpProtocol))
	}
	pkgs, err := p.owner.ConnectionOwner(network, netip.AddrPortFrom(src.Unmap(), uint16(r.SourcePort)),
		netip.AddrPortFrom(dst.Unmap(), uint16(r.DestinationPort)))
	if err != nil {
		return nil, p.ownerMiss(err)
	}
	if len(pkgs) == 0 {
		return nil, p.ownerMiss(errors.New("connection owner has no packages"))
	}
	return &adapter.ConnectionOwner{UserId: -1, AndroidPackageNames: pkgs}, nil
}

func (p *platform) ownerMiss(err error) error {
	if n := p.ownerMisses.Add(1); (n == 1 || n%100 == 0) && p.log != nil {
		p.log.Log(engine.LevelWarn, fmt.Sprintf("connection owner not found (%d time(s)): such connections are not "+
			"checked against the blocked apps and the apps directly through tayra and go by the other rules (vpn): %s", n, redact.Line(err.Error())))
	}
	return err
}
func (p *platform) UsePlatformWIFIMonitor() bool                 { return false }
func (p *platform) UsePlatformNotification() bool                { return false }
func (p *platform) SendNotification(*adapter.Notification) error { return errNotOnPlatform }
func (p *platform) CancelNotification(string, int32) error       { return errNotOnPlatform }
func (p *platform) UsePlatformNeighborResolver() bool            { return false }
func (p *platform) StartNeighborMonitor(adapter.NeighborUpdateListener) error {
	return errNotOnPlatform
}
func (p *platform) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (p *platform) UsePlatformShell() bool                                    { return false }
func (p *platform) CheckPlatformShell() error                                 { return errNotOnPlatform }
func (p *platform) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, errNotOnPlatform
}
func (p *platform) LookupUser(string) (*adapter.PlatformUser, error) { return nil, errNotOnPlatform }
func (p *platform) LookupSFTPServer() (string, error)                { return "", errNotOnPlatform }
func (p *platform) ReadSystemSSHHostKey() ([]byte, error)            { return nil, errNotOnPlatform }
func (p *platform) TailscaleHostname() string                        { return "" }
func (p *platform) UsePlatformBridge() bool                          { return false }
func (p *platform) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, errNotOnPlatform
}

func (p *platform) MyInterfaceAddress() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]netip.Addr(nil), p.tunAddrs...)
}

// setNetwork — новая сеть телефона (смена Wi-Fi ↔ мобильная, Ф1-1): sing-box получает событие и сбрасывает
// соединения, как при смене сети на настольной системе.
func (p *platform) setNetwork(n NetworkInterface) {
	p.mu.Lock()
	p.iface = n
	m := p.monitor
	p.mu.Unlock()
	if m != nil {
		m.notify()
	}
}

// monitor — сеть телефона по сведениям службы (без netlink).
type monitor struct {
	p         *platform
	mu        sync.Mutex
	callbacks list.List[tun.DefaultInterfaceUpdateCallback]
	mine      []string
}

var _ tun.DefaultInterfaceMonitor = (*monitor)(nil)

func (m *monitor) Start() error { return nil }
func (m *monitor) Close() error { return nil }

func (m *monitor) DefaultInterface() *control.Interface {
	m.p.mu.Lock()
	defer m.p.mu.Unlock()
	c := m.p.iface.control()
	return &c
}

func (m *monitor) OverrideAndroidVPN() bool { return false }
func (m *monitor) AndroidVPNEnabled() bool  { return false }

func (m *monitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callbacks.PushBack(cb)
}

func (m *monitor) UnregisterCallback(e *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks.Remove(e)
}

func (m *monitor) RegisterMyInterface(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mine = append(m.mine, name)
}

func (m *monitor) MyInterfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.mine...)
}

func (m *monitor) notify() {
	iface := m.DefaultInterface()
	m.mu.Lock()
	cbs := m.callbacks.Array()
	m.mu.Unlock()
	for _, cb := range cbs {
		cb(iface, 0)
	}
}
