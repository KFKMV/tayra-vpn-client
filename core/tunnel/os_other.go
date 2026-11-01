//go:build !windows

package tunnel

import (
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// platformSpec — Android: TUN — дескриптор службы (VpnService.Builder по TunPlan), конфиг sing-box без SystemTun.
func platformSpec(*singbox.Spec, nativev1.Feed, Platform) error { return nil }

// ownPackageRequired — свой пакет приложения нужен правилу «напрямую через Tayra» (Options.OwnPackage).
const ownPackageRequired = true
