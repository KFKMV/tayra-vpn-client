//go:build with_gvisor && with_quic && with_utls

package singbox

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/tuic"
)

// tagsBuilt — сборка с тегами BuildTags: стек gVisor для TUN, QUIC (TUIC) и uTLS (отпечаток ClientHello у
// ShadowTLS, AnyTLS, TUIC).
const tagsBuilt = true

func registerQUIC(r *outbound.Registry) { tuic.RegisterOutbound(r) }
