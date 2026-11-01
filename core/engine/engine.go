// Package engine — общие типы адаптеров VPN-движков (docs/02-engines.md). Устройство туннеля:
//
//   - один владелец TUN — sing-box (core/engine/singbox): TUN, DNS, правила маршрутизации, защита от утечек;
//   - входы нод — исходящие пути (Outbound) адаптеров: Xray-core (core/engine/xray) и amneziawg-go
//     (core/engine/awg) — объекты в том же процессе, которые sing-box зовёт своим выходом без портов на loopback;
//     профили самого sing-box (ShadowTLS, TUIC, AnyTLS) — фрагменты его конфига;
//   - сокеты движков проходят через Protector (VpnService.protect на Android, IP_UNICAST_IF на Windows), иначе ушли бы в
//     TUN по кругу.
package engine

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Info — что за движок встроен: модуль, закреплённая версия, лицензия и встроен ли он в эту сборку.
type Info struct {
	// Name — имя адаптера (xray, sing-box, amneziawg).
	Name string
	// Engines — значения поля engine ленты native-v1, которые обслуживает адаптер.
	Engines []string
	// Profiles — профили native-v1, которые адаптер поддерживает.
	Profiles []string
	Module   string
	Version  string
	License  string
	// Built — ядро встроено в эту сборку. false — адаптер-заглушка: каждый вход получает engine_not_built.
	Built bool
	// Takes — входы, которые лента отдаёт другому движку (поле engine), а эта сборка запускает этим адаптером, и
	// почему. Выбор явный: Registry.Route отдаёт такой вход сюда, служба пишет это в журнал при запуске туннеля.
	Takes []Takeover
}

// Takeover — вход ленты с движком Engine и профилем Profile на одном из транспортов Networks
// (Connection.Network), который адаптер запускает вместо названного лентой движка. Reason — почему (в журнал).
type Takeover struct {
	Engine   string
	Profile  string
	Networks []string
	Reason   string
}

// Matches — вход e подпадает под замену.
func (t Takeover) Matches(e nativev1.Endpoint) bool {
	return e.Engine == t.Engine && e.Profile == t.Profile && slices.Contains(t.Networks, e.Endpoint.Network)
}

// Protector — сокет движка идёт мимо TUN: на Android — VpnService.protect(fd) службы, на Windows — привязка сокета к
// физическому интерфейсу (IP_UNICAST_IF / IPV6_UNICAST_IF, служба tayra-service; этап W1, docs/08-windows-architecture.md).
// fd — то, что даёт syscall.RawConn.Control: дескриптор файла на Android и Linux, SOCKET на Windows. false — защитить
// не удалось, соединение не открывается (иначе трафик ушёл бы в TUN по кругу).
type Protector interface {
	Protect(fd uintptr) bool
}

// OwnerFinder — владелец соединения из TUN (Android: ConnectivityManager.getConnectionOwnerUid и
// PackageManager.getPackagesForUid; доступно только активной VPN-службе, Android 10+): пакеты приложения. network —
// tcp или udp, source — адрес на стороне TUN. Владельца нет — ошибка. Нужен, только если есть «Без интернета»: правило
// sing-box package_name → reject.
type OwnerFinder interface {
	ConnectionOwner(network string, source, destination netip.AddrPort) ([]string, error)
}

// Logger — журнал службы. Сообщения — без адресов, ключей и UUID: всё, что приходит из движков, проходит
// redact.Line до вызова Log.
type Logger interface {
	Log(level, message string)
}

// Уровни журнала.
const (
	LevelDebug = "debug"
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// OutboundConfig — что нужно адаптеру, чтобы открыть исходящий путь через вход ноды.
type OutboundConfig struct {
	Node     nativev1.Node
	Endpoint nativev1.Endpoint
	// Server — адрес входа, разрешённый вне туннеля DNS текущей сети (core/tunnel): движок соединяется с ним, а имя
	// Endpoint.Endpoint.Host остаётся для TLS (SNI) и заголовка Host — как если бы движок разрешил имя сам.
	Server netip.AddrPort
	// PrivateKey — приватный ключ пира WireGuard/AmneziaWG устройства (base64, только для этих движков). Хранится
	// в службе :vpn, сюда передаётся на время запуска и в журнал не пишется.
	PrivateKey string
	Protector  Protector
	Log        Logger
}

// Outbound — исходящий путь через один вход ноды.
type Outbound interface {
	Close() error
}

// Dialer — исходящий путь-объект в процессе (Xray-core, amneziawg-go): sing-box зовёт его своим выходом
// tayra-bridge (core/engine/singbox), без портов на loopback.
type Dialer interface {
	Outbound
	// DialContext — TCP-соединение до address (host:port, host — IP или имя: имя разрешается на стороне движка).
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	// ListenPacket — UDP-сокет через вход; адрес назначения — у каждого пакета (*net.UDPAddr).
	ListenPacket(ctx context.Context) (net.PacketConn, error)
}

// ConfigOutbound — исходящий путь-фрагмент конфига sing-box (его собственные профили).
type ConfigOutbound interface {
	Outbound
	// SingBoxOutbounds — outbounds sing-box; первый — вход с тегом tag, остальные — вспомогательные (detour).
	SingBoxOutbounds(tag string) ([]map[string]any, error)
}

// Adapter — адаптер движка входов.
type Adapter interface {
	Info() Info
	// Check — может ли эта сборка запустить вход e: nil или *coreerr.Error с кодом (engine_not_built,
	// profile_unsupported, endpoint_invalid). Ответ показывается в панели протоколов, а не прячется.
	Check(e nativev1.Endpoint) error
	// NewOutbound — исходящий путь; ничего не соединяет, пока через него не пойдёт трафик.
	NewOutbound(ctx context.Context, cfg OutboundConfig) (Outbound, error)
}
