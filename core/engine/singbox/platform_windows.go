//go:build windows

package singbox

import (
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// На Windows дескриптора TUN от системы нет: TUN (Wintun, вшитый в sing-tun) создаёт сам sing-box с auto_route и
// strict_route: false, kill switch — своя прослойка WFP службы. Это этап W1 (docs/08-windows-architecture.md, «Туннель»);
// до него запуск туннеля на Windows явно отказывает кодом not_supported_on_windows, а не открывает что-то наполовину.

// checkTun — на Windows туннель ещё не запускается (W1).
func checkTun(int) error {
	return coreerr.New(coreerr.NotSupportedOnWindows, "tunnel start on windows: wintun tun is stage W1")
}

// OpenInterface — не вызывается, пока checkTun отказывает; ответ тот же, если sing-box всё же спросит.
func (p *platform) OpenInterface(*tun.Options, option.TunPlatformOptions) (tun.Tun, error) {
	return nil, coreerr.New(coreerr.NotSupportedOnWindows, "tun by descriptor on windows: wintun tun is stage W1")
}
