// Package nativev1 — разбор ленты native-v1 панели Tayra (GET /sub/{token}?format=native-v1; контракт — схема
// NativeConfig в internal/api/openapi/account-v1.yaml репозитория VPN-system, docs/19 там же).
//
// Правила контракта: поля только добавляются, schema_version не меняется; клиент пропускает незнакомые поля, а
// незнакомые значения строк (движок, профиль, причина) не роняют разбор — они попадают в Notices с кодом, и
// вызывающий пишет их в журнал и показывает вход как «не поддерживается этой версией». Молча ничего не пропускается.
package nativev1

import "time"

// SchemaVersion — версия контракта, которую понимает эта сборка.
const SchemaVersion = 1

// Config — лента целиком (NativeConfig).
type Config struct {
	SchemaVersion  int          `json:"schema_version"`
	Active         bool         `json:"active"`
	VPNBlocked     bool         `json:"vpn_blocked"`
	OverLimit      bool         `json:"over_device_limit"`
	ExpiresAt      time.Time    `json:"expires_at"`
	UpdateMinutes  int          `json:"update_minutes"`
	NodeSelection  string       `json:"node_selection"`
	Pinned         bool         `json:"pinned"`
	PinUnavailable bool         `json:"pin_unavailable"`
	Settings       *AppSettings `json:"settings,omitempty"`
	Requirements   Requirements `json:"requirements"`
	PlaceOrder     PlaceOrder   `json:"place_order"`
	Choice         Choice       `json:"choice"`
	Nodes          []Node       `json:"nodes"`
}

// Requirements — требования защиты, которые клиент обязан выполнить (не подтверждение, что ОС их уже применила).
type Requirements struct {
	KillSwitch              bool   `json:"kill_switch"`
	DNS                     string `json:"dns"`
	IPv6                    string `json:"ipv6"`
	CertificateVerification bool   `json:"certificate_verification"`
}

// Известные значения требований.
const (
	DNSTunnel               = "tunnel"
	IPv6BlockUnlessTunneled = "block_unless_tunneled"
)

// PlaceOrder — правило порядка мест в Nodes: nearest, panel, none.
type PlaceOrder struct {
	Rule string `json:"rule"`
}

// Place — место: страна (ISO 3166-1 alpha-2) и, если выбран, город по-английски.
type Place struct {
	Country string `json:"country"`
	City    string `json:"city,omitempty"`
}

// Choice — выбор устройства (решение Д5): место (nil — «Авто») и протокол (значение настройки protocol).
type Choice struct {
	Place    *Place `json:"place"`
	Protocol string `json:"protocol"`
}

// Node — нода ленты с входами.
type Node struct {
	Name        string            `json:"name"`
	Label       string            `json:"label"`
	Country     string            `json:"country"`
	City        string            `json:"city"`
	CityLocal   map[string]string `json:"city_local"`
	ExitIPv6    bool              `json:"exit_ipv6"`
	ChoicePlace bool              `json:"choice_place"`
	Endpoints   []Endpoint        `json:"endpoints"`
	Unavailable []Unavailable     `json:"unavailable,omitempty"`
}

// Endpoint — вход ноды для этого устройства (NativeEndpoint).
type Endpoint struct {
	DeviceUUID     string     `json:"device_uuid"`
	Engine         string     `json:"engine"`
	Profile        string     `json:"profile"`
	ProfileLabel   string     `json:"profile_label"`
	ChoiceProtocol bool       `json:"choice_protocol"`
	Endpoint       Connection `json:"endpoint"`
	// Credential — UUID, пароль или "server-key:device-key" (Shadowsocks-2022); у пира WireGuard/AmneziaWG — "".
	Credential string  `json:"credential"`
	Peer       *WGPeer `json:"peer,omitempty"`
}

// Connection — полные параметры подключения (ProtocolEndpoint). Секреты в журнал не пишутся: в Notice попадают
// только имя ноды, id и профиль входа.
type Connection struct {
	ID          string     `json:"id"`
	Protocol    string     `json:"protocol"`
	Port        int        `json:"port"`
	Host        string     `json:"host,omitempty"`
	Network     string     `json:"network,omitempty"`
	Security    string     `json:"security,omitempty"`
	ServerName  string     `json:"server_name,omitempty"`
	PublicKey   string     `json:"public_key,omitempty"`
	ShortID     string     `json:"short_id,omitempty"`
	Flow        string     `json:"flow,omitempty"`
	Path        string     `json:"path,omitempty"`
	HTTPHost    string     `json:"http_host,omitempty"`
	ServiceName string     `json:"service_name,omitempty"`
	Mode        string     `json:"mode,omitempty"`
	ALPN        []string   `json:"alpn,omitempty"`
	Certificate string     `json:"certificate,omitempty"`
	SSMethod    string     `json:"ss_method,omitempty"`
	SSServerKey string     `json:"ss_server_key,omitempty"`
	ShadowTLS   *ShadowTLS `json:"shadowtls,omitempty"`
	// UDPOverTCP — версия UDP-over-TCP (UoT, протокол sing), которой UDP (DNS, QUIC) идёт через вход внутри
	// TCP-соединения Shadowsocks; 0 (поля нет) — нода UoT не объявила, и UDP через вход не передаётся (VPN-system
	// docs/02, «Shadowsocks-2022 + ShadowTLS: UDP»). Допустимо только UDPOverTCPVersion и только у Shadowsocks.
	UDPOverTCP int  `json:"udp_over_tcp,omitempty"`
	AWG        *AWG `json:"awg,omitempty"`
	// Obfs — обфускация Hysteria2 (VPN-system docs/02, «Hysteria2: Salamander и смена портов»); нет поля — обычный
	// QUIC. Незнакомый тип — замечание endpoint_invalid: без обфускации к такому входу не подключиться.
	Obfs *Obfs `json:"obfs,omitempty"`
	// Hop — смена UDP-портов Hysteria2: случайный порт из From–To, кроме Except, смена каждые Interval секунд; нет
	// поля — только Port.
	Hop *PortHop `json:"hop,omitempty"`
}

// ObfsSalamander — единственный тип обфускации Hysteria2, который знает эта версия контракта.
const ObfsSalamander = "salamander"

// Obfs — тип и пароль обфускации (пароль — общий для ноды, в журнал не пишется).
type Obfs struct {
	Type     string `json:"type"`
	Password string `json:"password"`
}

// PortHop — диапазон портов (включительно), порты-исключения и интервал смены, с.
//
// Except — UDP-порты других служб ноды внутри диапазона (TUIC и т. п.; VPN-system docs/02, «Hysteria2: Salamander и
// смена портов»): нода их не перенаправляет на вход, и клиент на них не шлёт. Поле в ленте обязательно (пустой
// список — исключений нет); нет его (nil) — замечание endpoint_invalid: без него клиент слал бы часть пакетов чужой
// службе. По возрастанию, без повторов, внутри From–To.
type PortHop struct {
	From     int   `json:"from"`
	To       int   `json:"to"`
	Except   []int `json:"except"`
	Interval int   `json:"interval"`
}

// PortRange — порты From–To включительно (From == To — один порт).
type PortRange struct{ From, To int }

// Ranges — диапазон без портов Except: непрерывные отрезки по возрастанию (так их принимает Xray: udpHop.ports —
// «from-to,from-to»). Except должен пройти проверку разбора (hopInvalid).
func (h PortHop) Ranges() []PortRange {
	var out []PortRange
	from := h.From
	for _, p := range h.Except {
		if p > from {
			out = append(out, PortRange{from, p - 1})
		}
		from = p + 1
	}
	if from <= h.To {
		out = append(out, PortRange{from, h.To})
	}
	return out
}

// MinHopInterval — наименьший интервал смены порта (с), как у панели и Xray.
const MinHopInterval = 5

// UDPOverTCPVersion — единственная версия UoT контракта (Connection.UDPOverTCP): v2, в sing-box —
// udp_over_tcp.version 2.
const UDPOverTCPVersion = 2

// ShadowTLS — параметры ShadowTLS v3.
type ShadowTLS struct {
	Version    int    `json:"version"`
	ServerName string `json:"server_name"`
	Password   string `json:"password"`
}

// AWG — параметры AmneziaWG 3.1 (Jc, Jmin, Jmax, S1–S4, H1–H4, I1–I5 …).
type AWG struct {
	Version    string            `json:"version"`
	Parameters map[string]string `json:"parameters"`
}

// WGPeer — интерфейс пира WireGuard/AmneziaWG приложения; приватный ключ — только на устройстве.
type WGPeer struct {
	Protocol   string   `json:"protocol"`
	Address    string   `json:"address"`
	TunnelNet  string   `json:"tunnel_net"`
	Gateway    string   `json:"gateway"`
	DNS        []string `json:"dns"`
	AllowedIPs []string `json:"allowed_ips"`
	MTU        int      `json:"mtu"`
	Keepalive  int      `json:"keepalive"`
	IPv6       bool     `json:"ipv6"`
}

// Unavailable — вход, который клиент сейчас не получает, и причина.
type Unavailable struct {
	ID           string `json:"id"`
	Profile      string `json:"profile"`
	ProfileLabel string `json:"profile_label"`
	Reason       string `json:"reason"`
}

// AppSettings — настройки устройства нашего приложения, готовые к применению (docs/04 VPN-system).
type AppSettings struct {
	LANBypass bool    `json:"lan_bypass"`
	Protocol  string  `json:"protocol"`
	Routing   Routing `json:"routing"`
}

// Routing — маршрутизация: apps, tun_exclude, rules (первое совпадение), final — применяется как есть.
type Routing struct {
	Mode       string      `json:"mode"`
	Apps       Apps        `json:"apps"`
	TunExclude []string    `json:"tun_exclude"`
	Rules      []RouteRule `json:"rules"`
	Final      string      `json:"final"`
}

// Apps — приложения: all, bypass (перечисленные мимо VPN), only (через VPN только перечисленные); «Без интернета» и
// kill switch для приложений через VPN (VPN-system docs/04, «Приложения без интернета и kill switch для приложений»).
type Apps struct {
	Mode string   `json:"mode"`
	List []string `json:"list"`
	// Hidden — «Скрыть VPN от приложения» (VPN-system docs/04, «Приложения мимо VPN: напрямую через Tayra или скрыть
	// VPN»): какие приложения мимо VPN исключает из VPN сама система (addDisallowedApplication); остальные приложения мимо
	// VPN — «напрямую через Tayra» (в TUN, ядро выпускает их напрямую). nil — поля нет (панель старше 28.10.2026): все
	// приложения мимо VPN исключает система, как раньше, разбор добавляет замечание apps_hidden_missing.
	Hidden []string `json:"hidden"`
	// Blocked — «Без интернета»: эти приложения не выходят в интернет ни через VPN, ни мимо. nil — поля нет (панель
	// старше 26.10.2026): блокировать нечего, разбор добавляет замечание apps_block_missing.
	Blocked []string `json:"blocked"`
	// KillSwitch — приложения, идущие через VPN, без VPN в интернет не выходят. nil — поля нет (как Blocked).
	KillSwitch *bool `json:"kill_switch"`
}

// BlockedApps — «Без интернета»; поля нет — пусто (замечание apps_block_missing уже в ленте).
func (a Apps) BlockedApps() []string {
	if a.Blocked == nil {
		return []string{}
	}
	return a.Blocked
}

// ThroughTayra — знает ли панель «напрямую через Tayra» (поле hidden есть): иначе все приложения мимо VPN исключает
// система (замечание apps_hidden_missing уже в ленте).
func (a Apps) ThroughTayra() bool { return a.Hidden != nil }

// KillSwitchOn — kill switch для приложений; поля нет — выключен (замечание apps_block_missing уже в ленте).
func (a Apps) KillSwitchOn() bool { return a.KillSwitch != nil && *a.KillSwitch }

// RouteRule — правило маршрута: сети и сайты со всеми поддоменами → outbound (vpn или direct).
type RouteRule struct {
	Outbound     string   `json:"outbound"`
	IPCIDR       []string `json:"ip_cidr,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
}

// Движки входов (поле engine). Список может расти: незнакомый — Notice engine_unknown.
const (
	EngineXray      = "xray"
	EngineSingBox   = "sing-box"
	EngineAmneziaWG = "amneziawg"
	EngineWireGuard = "wireguard"
)

// KnownEngines — движки, которые знает эта версия контракта.
var KnownEngines = []string{EngineXray, EngineSingBox, EngineAmneziaWG, EngineWireGuard}

// Профили входов (поле profile), по порядку показа, как protocols.Profiles сервера.
const (
	ProfileVLESSReality = "vless_reality"
	ProfileVLESSXHTTP   = "vless_xhttp"
	ProfileVLESSTLS     = "vless_tls"
	ProfileTrojan       = "trojan"
	ProfileHysteria2    = "hysteria2"
	ProfileSSShadowTLS  = "ss_shadowtls"
	ProfileShadowsocks  = "shadowsocks"
	ProfileTUIC         = "tuic"
	ProfileAnyTLS       = "anytls"
	ProfileAmneziaWG    = "amneziawg"
	ProfileWireGuard    = "wireguard"
)

// KnownProfiles — профили, которые знает эта версия контракта.
var KnownProfiles = []string{ProfileVLESSReality, ProfileVLESSXHTTP, ProfileVLESSTLS, ProfileTrojan, ProfileHysteria2,
	ProfileSSShadowTLS, ProfileShadowsocks, ProfileTUIC, ProfileAnyTLS, ProfileAmneziaWG, ProfileWireGuard}

// Причины Unavailable. Список может расти: незнакомая — Notice reason_unknown, вход показывается недоступным.
const (
	ReasonPrimaryTCPUnreachable  = "primary_tcp_unreachable"
	ReasonDeviceKeyRequired      = "device_key_required"
	ReasonPeerOnOtherNode        = "peer_on_other_node"
	ReasonPeerGatewayUnavailable = "peer_gateway_unavailable"
)

// KnownReasons — причины, которые знает эта версия контракта.
var KnownReasons = []string{ReasonPrimaryTCPUnreachable, ReasonDeviceKeyRequired, ReasonPeerOnOtherNode,
	ReasonPeerGatewayUnavailable}
