package nativev1

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// Коды замечаний разбора (Notice.Code). Замечание не останавливает разбор: вызывающий пишет его в журнал, а вход с
// замечанием показывает как «не поддерживается этой версией приложения» (docs/05-errors.md, «Замечания ленты»).
const (
	NoticeEngineUnknown   = "engine_unknown"
	NoticeProfileUnknown  = "profile_unknown"
	NoticeReasonUnknown   = "reason_unknown"
	NoticeEndpointInvalid = "endpoint_invalid"
	// NoticeAppsBlockMissing — в settings.routing.apps нет blocked или kill_switch (панель старше 26.10.2026): «Без
	// интернета» и kill switch для приложений не действуют — это видно в журнале службы, а не подставляется молча.
	NoticeAppsBlockMissing = "apps_block_missing"
	// NoticeAppsHiddenMissing — в settings.routing.apps нет hidden (панель старше 28.10.2026): приложения мимо VPN
	// исключает система, как раньше, — «напрямую через Tayra» не действует; это видно в журнале службы.
	NoticeAppsHiddenMissing = "apps_hidden_missing"
)

// Notice — замечание к ленте. Без адресов, ключей и UUID: только имя ноды, id и профиль входа и само значение.
type Notice struct {
	Code       string
	Node       string
	EndpointID string
	Profile    string
	// Value — незнакомое значение (движок, профиль, причина) или что именно не так со входом.
	Value string
}

func (n Notice) String() string {
	return fmt.Sprintf("%s: node=%s endpoint=%s profile=%s value=%q", n.Code, n.Node, n.EndpointID, n.Profile, n.Value)
}

// Feed — разобранная лента и замечания к ней.
type Feed struct {
	Config  Config
	Notices []Notice
}

// Usable — вход можно передавать адаптеру движка: у него нет замечаний разбора. Остальные входы остаются в ленте и
// показываются со статусом, а не пропадают.
func (f Feed) Usable(node, endpoint int) bool {
	n := f.Config.Nodes[node]
	e := n.Endpoints[endpoint]
	for _, x := range f.Notices {
		if x.Node == n.Name && x.EndpointID == e.Endpoint.ID && x.Code != NoticeReasonUnknown {
			return false
		}
	}
	return true
}

// Parse разбирает тело ленты. Незнакомые поля пропускаются (контракт растёт добавлениями). Ошибка — только если
// ленту нельзя применить целиком: не JSON, другая schema_version или незнакомое требование защиты.
func Parse(data []byte) (Feed, error) {
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Feed{}, coreerr.Wrap(coreerr.FeedJSONInvalid, err, "native-v1 body is not valid JSON of the expected shape")
	}
	return check(c)
}

// ParseStrict — как Parse, но незнакомое поле — ошибка. Только для тестов контракта: так новое поле сервера не
// теряется незаметно (contract/native-v1/README.md). Приложение пользуется Parse.
func ParseStrict(data []byte) (Feed, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return Feed{}, coreerr.Wrap(coreerr.FeedJSONInvalid, err, "native-v1 body does not match the client types")
	}
	return check(c)
}

func check(c Config) (Feed, error) {
	if c.SchemaVersion != SchemaVersion {
		return Feed{}, coreerr.New(coreerr.FeedSchemaUnsupported, "schema_version %d, this build understands %d",
			c.SchemaVersion, SchemaVersion)
	}
	// Требования защиты не пропускаются: незнакомое значение значит, что приложение не может обещать его выполнить.
	if c.Requirements.DNS != DNSTunnel {
		return Feed{}, coreerr.New(coreerr.FeedRequirementUnknown, "requirements.dns %q", c.Requirements.DNS)
	}
	if c.Requirements.IPv6 != IPv6BlockUnlessTunneled {
		return Feed{}, coreerr.New(coreerr.FeedRequirementUnknown, "requirements.ipv6 %q", c.Requirements.IPv6)
	}
	f := Feed{Config: c}
	if f.Config.Nodes == nil {
		f.Config.Nodes = []Node{}
	}
	if s := c.Settings; s != nil && (s.Routing.Apps.Blocked == nil || s.Routing.Apps.KillSwitch == nil) {
		f.Notices = append(f.Notices, Notice{Code: NoticeAppsBlockMissing,
			Value: "routing.apps has no blocked or kill_switch: no blocked apps, kill switch for apps off"})
	}
	if s := c.Settings; s != nil && s.Routing.Apps.Hidden == nil && s.Routing.Apps.Mode != "all" {
		f.Notices = append(f.Notices, Notice{Code: NoticeAppsHiddenMissing,
			Value: "routing.apps has no hidden: every app outside VPN is taken out of the tunnel by the system, as before"})
	}
	for _, n := range f.Config.Nodes {
		for _, e := range n.Endpoints {
			at := Notice{Node: n.Name, EndpointID: e.Endpoint.ID, Profile: e.Profile}
			if !slices.Contains(KnownEngines, e.Engine) {
				at.Code, at.Value = NoticeEngineUnknown, e.Engine
				f.Notices = append(f.Notices, at)
			}
			if !slices.Contains(KnownProfiles, e.Profile) {
				at.Code, at.Value = NoticeProfileUnknown, e.Profile
				f.Notices = append(f.Notices, at)
			}
			if bad := invalid(e); bad != "" {
				at.Code, at.Value = NoticeEndpointInvalid, bad
				f.Notices = append(f.Notices, at)
			}
		}
		for _, u := range n.Unavailable {
			if !slices.Contains(KnownReasons, u.Reason) {
				f.Notices = append(f.Notices, Notice{Code: NoticeReasonUnknown, Node: n.Name, EndpointID: u.ID,
					Profile: u.Profile, Value: u.Reason})
			}
		}
	}
	return f, nil
}

// invalid — чего не хватает входу e ("" — всё на месте). Пустой host сервер заменяет адресом ноды, поэтому в ленте
// он обязателен; у пира WireGuard/AmneziaWG нужен peer.
func invalid(e Endpoint) string {
	c := e.Endpoint
	switch {
	case c.ID == "":
		return "id is empty"
	case c.Protocol == "":
		return "protocol is empty"
	case c.Port < 1 || c.Port > 65535:
		return fmt.Sprintf("port %d out of range", c.Port)
	case c.Host == "":
		return "host is empty"
	case (e.Engine == EngineAmneziaWG || e.Engine == EngineWireGuard) && e.Peer == nil:
		return "peer is missing"
	case e.Engine != EngineAmneziaWG && e.Engine != EngineWireGuard && e.Credential == "":
		return "credential is empty"
	case c.UDPOverTCP != 0 && (c.Protocol != "shadowsocks" || c.UDPOverTCP != UDPOverTCPVersion):
		// Как Validate панели: другой версии UoT клиент не знает, а у других протоколов UoT нет — не подставляем v2.
		return fmt.Sprintf("udp_over_tcp %d is only for shadowsocks and only version %d", c.UDPOverTCP, UDPOverTCPVersion)
	case (c.Obfs != nil || c.Hop != nil) && c.Protocol != "hysteria2":
		return "obfs and hop are only for hysteria2"
	case c.Obfs != nil && c.Obfs.Type != ObfsSalamander:
		// Обфускацию не пропускаем: без неё нода пакеты отбросит, а подключение «без» выглядело бы рабочим входом.
		return fmt.Sprintf("obfs type %q is not supported (only %s)", c.Obfs.Type, ObfsSalamander)
	case c.Obfs != nil && len(c.Obfs.Password) < 4:
		return "obfs password is shorter than 4 bytes"
	case c.Hop != nil && (c.Hop.From < 1 || c.Hop.To > 65535 || c.Hop.From >= c.Hop.To || c.Hop.Interval < MinHopInterval):
		return fmt.Sprintf("hop %d-%d every %ds: want 1 <= from < to <= 65535 and at least %ds", c.Hop.From, c.Hop.To,
			c.Hop.Interval, MinHopInterval)
	case c.Hop != nil:
		return hopInvalid(*c.Hop)
	}
	return ""
}

// hopInvalid — причина, по которой исключения смены портов не применить ("" — всё верно): поля нет (панель старше
// 27.10.2026 — без него клиент слал бы на порты других служб ноды), не по возрастанию, вне диапазона, или после них в
// диапазоне меньше двух портов.
func hopInvalid(h PortHop) string {
	if h.Except == nil {
		return "hop has no except list: the ports of other node services are unknown"
	}
	for i, p := range h.Except {
		if p < h.From || p > h.To || (i > 0 && p <= h.Except[i-1]) {
			return fmt.Sprintf("hop except ports must be ascending, unique and inside %d-%d", h.From, h.To)
		}
	}
	if h.To-h.From+1-len(h.Except) < 2 {
		return fmt.Sprintf("hop %d-%d leaves fewer than 2 ports without %d excepted ones", h.From, h.To, len(h.Except))
	}
	return ""
}
