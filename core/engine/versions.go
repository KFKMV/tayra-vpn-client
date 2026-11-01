package engine

// Закреплённые версии ядер — той же линии, что на нодах панели (VPN-system: go.mod, install/, docs/18). Меняются
// только вместе с нодами и через бета-канал; таблица версий и лицензий — docs/02-engines.md, совпадение проверяет
// TestVersionsDocumented.
const (
	SingBoxModule  = "github.com/sagernet/sing-box"
	SingBoxVersion = "v1.14.3"
	SingBoxLicense = "GPL-3.0-or-later"

	XrayModule  = "github.com/xtls/xray-core"
	XrayVersion = "v1.260327.0"
	XrayLicense = "MPL-2.0"

	AmneziaWGModule = "github.com/amnezia-vpn/amneziawg-go/v3"
	// AmneziaWGVersion — тег сборки нод; AmneziaWGCommit — тот же коммит, что AWG_VERSION установщика нод.
	AmneziaWGVersion = "v3.1.20260828"
	AmneziaWGCommit  = "b5928efb6ca19f0153958460c3d141f04abc5c2e"
	AmneziaWGLicense = "MIT"
)
