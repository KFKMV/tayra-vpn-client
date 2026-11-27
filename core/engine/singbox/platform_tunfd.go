//go:build !windows

package singbox

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// TUN по готовому дескриптору — Android (VpnService.Builder.establish) и живой тест на Linux. На Windows дескриптора
// нет: TUN создаёт sing-tun через Wintun (platform_windows.go).

// OpenInterface — TUN по дескриптору службы (VpnService.Builder.establish). Дескриптор дублируется: sing-box
// закрывает свою копию при остановке, а служба держит свою, пока туннель нужен, — смена конфига не закрывает TUN.
func (p *platform) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if testTun != nil {
		// Только тест стека (ipv6gate_stack_test.go): TUN в памяти, пакеты пишет и читает сам тест.
		options.Name = "tayra-test"
		return testTun, nil
	}
	name, err := tunName(p.tunFD)
	if err != nil {
		return nil, err
	}
	dup, err := unix.Dup(p.tunFD)
	if err != nil {
		return nil, fmt.Errorf("dup tun file descriptor: %w", err)
	}
	options.Name = name
	options.FileDescriptor = dup
	if options.InterfaceMonitor != nil {
		options.InterfaceMonitor.RegisterMyInterface(name)
	}
	p.mu.Lock()
	p.tunAddrs = nil
	for _, a := range options.Inet4Address {
		p.tunAddrs = append(p.tunAddrs, a.Addr())
	}
	for _, a := range options.Inet6Address {
		p.tunAddrs = append(p.tunAddrs, a.Addr())
	}
	p.mu.Unlock()
	t, err := tun.New(*options)
	if err != nil {
		closeErr := unix.Close(dup)
		return nil, errors.Join(fmt.Errorf("open tun: %w", err), closeErr)
	}
	return t, nil
}

// testTun — TUN в памяти для теста стека (задаёт только ipv6gate_stack_test.go; в приложении всегда nil — TUN всегда
// по дескриптору службы).
var testTun tun.Tun

// tunName — имя интерфейса TUN по дескриптору (ioctl TUNGETIFF).
func tunName(fd int) (string, error) {
	var ifr [unix.IFNAMSIZ + 64]byte
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNGETIFF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return "", coreerr.Wrap(coreerr.TunnelOptionsInvalid, errno, "tun descriptor %d is not a TUN device", fd)
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

// checkPlatform — у службы Android есть дескриптор TUN (больше 0) и сеть телефона; TUN системой sing-box здесь не
// создаёт (Spec.SystemTun — только Windows).
func checkPlatform(o StartOptions) error {
	if o.TunFD <= 0 {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "tun descriptor %d", o.TunFD)
	}
	if o.Spec.SystemTun != nil {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "system tun is windows only: here the tun comes as a descriptor")
	}
	return o.Network.valid()
}

// checkSetNetwork — смену сети сообщает служба Android.
func checkSetNetwork() error { return nil }

// Сеть телефона — от службы (без netlink: на Android 11+ он приложению недоступен), монитор сети по умолчанию — её же
// сведения (monitor, platform.go).
func (p *platform) UsePlatformDefaultInterfaceMonitor() bool { return true }

func (p *platform) UsePlatformNetworkInterfaces() bool { return true }
