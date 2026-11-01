//go:build !(with_gvisor && with_quic && with_utls)

package singbox

import "github.com/sagernet/sing-box/adapter/outbound"

// tagsBuilt — сборка без тегов BuildTags: туннель не запускается (engine_not_built с подсказкой пересобрать), а не
// работает без части протоколов молча.
const tagsBuilt = false

func registerQUIC(*outbound.Registry) {}
