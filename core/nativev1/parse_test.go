package nativev1

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// fixture — настоящий ответ панели из contract/native-v1 (общий источник с тестами Dart).
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestParseRealFeed — лента устройства app с выбранным местом и протоколом: все виды входов, отметки выбора,
// нода без выхода по IPv6, вход AmneziaWG без ключа — в unavailable. Строгий разбор: в образце нет полей, которых
// не знают наши типы.
func TestParseRealFeed(t *testing.T) {
	f, err := ParseStrict(fixture(t, "native-v1-app-trojan-pinned.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := f.Config
	if !c.Active || !c.Pinned || c.UpdateMinutes != 1 || c.PlaceOrder.Rule != "nearest" || c.Settings == nil {
		t.Fatalf("header: %+v", c)
	}
	if c.Choice.Place == nil || c.Choice.Place.Country != "DE" || c.Choice.Place.City != "Nuremberg" || c.Choice.Protocol != "trojan" {
		t.Errorf("choice: %+v", c.Choice)
	}
	if !c.Requirements.KillSwitch || !c.Requirements.CertificateVerification {
		t.Errorf("requirements: %+v", c.Requirements)
	}
	if r := c.Settings.Routing; r.Mode != "all" || r.Final != "vpn" || r.Apps.Mode != "all" || len(r.TunExclude) == 0 {
		t.Errorf("routing: %+v", r)
	}
	if len(c.Nodes) != 2 {
		t.Fatalf("nodes: %d", len(c.Nodes))
	}
	de, fi := c.Nodes[0], c.Nodes[1]
	if !de.ChoicePlace || fi.ChoicePlace || !de.ExitIPv6 || fi.ExitIPv6 || de.CityLocal["ru"] != "Нюрнберг" || fi.CityLocal == nil {
		t.Errorf("nodes: %+v / %+v", de, fi)
	}
	var got []string
	for _, n := range c.Nodes {
		for _, e := range n.Endpoints {
			mark := ""
			if e.ChoiceProtocol {
				mark = "*"
			}
			got = append(got, e.Profile+mark+"/"+e.Engine)
		}
		for _, u := range n.Unavailable {
			got = append(got, u.Profile+"!"+u.Reason)
		}
	}
	want := "vless_reality/xray vless_xhttp/xray trojan*/xray hysteria2/xray amneziawg!device_key_required ss_shadowtls/sing-box"
	if strings.Join(got, " ") != want {
		t.Errorf("endpoints:\n %s\nwant\n %s", strings.Join(got, " "), want)
	}
	ss := fi.Endpoints[0]
	// Образец — нода, агент которой UoT не объявил (старее 24.10.2026): поля нет.
	if ss.Endpoint.ShadowTLS == nil || ss.Endpoint.ShadowTLS.Version != 3 || !strings.Contains(ss.Credential, ":") ||
		ss.Endpoint.UDPOverTCP != 0 {
		t.Errorf("shadowtls: %+v", ss)
	}
	if xh := de.Endpoints[1].Endpoint; xh.Network != "xhttp" || xh.Host != "edge.example.com" || xh.Mode != "auto" || len(xh.ALPN) != 1 {
		t.Errorf("xhttp: %+v", xh)
	}
	if len(f.Notices) != 0 {
		t.Errorf("notices: %v", f.Notices)
	}
	for i := range de.Endpoints {
		if !f.Usable(0, i) {
			t.Errorf("endpoint %d not usable", i)
		}
	}
}

// TestParseTUICAnyTLS — входы TUIC v5 и AnyTLS от панели (VPN-system, TLS-входы на sing-box ноды): профили tuic и
// anytls у движка sing-box, выбран протокол tuic, учётные данные — UUID устройства, у TUIC — UDP и ALPN h3.
func TestParseTUICAnyTLS(t *testing.T) {
	f, err := ParseStrict(fixture(t, "native-v1-app-tuic-anytls.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := f.Config
	if c.Choice.Protocol != "tuic" || len(c.Nodes) != 2 || len(c.Nodes[0].Endpoints) != 3 {
		t.Fatalf("feed: %+v", c)
	}
	tu, at := c.Nodes[0].Endpoints[1], c.Nodes[0].Endpoints[2]
	if tu.Profile != ProfileTUIC || tu.Engine != EngineSingBox || !tu.ChoiceProtocol || tu.Credential != tu.DeviceUUID ||
		tu.Endpoint.Network != "udp" || tu.Endpoint.Security != "tls" || len(tu.Endpoint.ALPN) != 1 || tu.Endpoint.ALPN[0] != "h3" {
		t.Errorf("tuic: %+v", tu)
	}
	if at.Profile != ProfileAnyTLS || at.Engine != EngineSingBox || at.ChoiceProtocol || at.Credential != at.DeviceUUID ||
		at.Endpoint.Network != "raw" || at.Endpoint.Security != "tls" || at.Endpoint.ServerName != tu.Endpoint.ServerName {
		t.Errorf("anytls: %+v", at)
	}
	if !f.Usable(0, 1) || !f.Usable(0, 2) {
		t.Error("tuic and anytls must be usable")
	}
}

// TestParseAWGPeer — вход AmneziaWG с пиром устройства: peer на месте, учётных данных нет (ключ — на устройстве).
func TestParseAWGPeer(t *testing.T) {
	f, err := ParseStrict(fixture(t, "native-v1-app-awg-peer.json"))
	if err != nil {
		t.Fatal(err)
	}
	de := f.Config.Nodes[0]
	if len(de.Unavailable) != 0 || len(de.Endpoints) != 5 {
		t.Fatalf("de: %+v", de)
	}
	e := de.Endpoints[4]
	if e.Engine != EngineAmneziaWG || e.Credential != "" || e.Peer == nil || e.Peer.MTU != 1280 || e.Peer.IPv6 ||
		e.Endpoint.AWG == nil || e.Endpoint.AWG.Version != "3.1" || e.Endpoint.AWG.Parameters["Jc"] != "6" {
		t.Errorf("awg: %+v %+v", e, e.Peer)
	}
	if len(f.Notices) != 0 || !f.Usable(0, 4) {
		t.Errorf("notices: %v", f.Notices)
	}
	// Вход ShadowTLS этого образца — с UoT v2, как объявляет агент ноды с 24.10.2026.
	if ss := f.Config.Nodes[1].Endpoints[0]; ss.Profile != ProfileSSShadowTLS || ss.Endpoint.UDPOverTCP != UDPOverTCPVersion {
		t.Errorf("shadowtls udp_over_tcp: %+v", ss.Endpoint)
	}
}

// TestParseInactive — подписка не действует: нод нет, настройки и требования на месте.
func TestParseInactive(t *testing.T) {
	f, err := ParseStrict(fixture(t, "native-v1-inactive.json"))
	if err != nil {
		t.Fatal(err)
	}
	if f.Config.Active || len(f.Config.Nodes) != 0 || f.Config.Choice.Place != nil || f.Config.Settings == nil {
		t.Errorf("inactive: %+v", f.Config)
	}
}

// TestParseTolerant — новое поле и незнакомые значения не ломают разбор: поле пропускается, значения — замечания с
// кодом, вход остаётся в ленте, но адаптеру не передаётся.
func TestParseTolerant(t *testing.T) {
	body := string(fixture(t, "native-v1-app-trojan-pinned.json"))
	body = strings.Replace(body, `"schema_version": 1,`, `"schema_version": 1, "future_field": {"x": 1},`, 1)
	body = strings.Replace(body, `"engine": "sing-box"`, `"engine": "future-engine"`, 1)
	body = strings.Replace(body, `"profile": "hysteria2"`, `"profile": "hysteria3"`, 1)
	body = strings.Replace(body, `"reason": "device_key_required"`, `"reason": "future_reason"`, 1)
	if _, err := ParseStrict([]byte(body)); err == nil {
		t.Error("strict parse accepted an unknown field")
	}
	f, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, n := range f.Notices {
		codes = append(codes, n.Code+"="+n.Value)
	}
	want := "profile_unknown=hysteria3 reason_unknown=future_reason engine_unknown=future-engine"
	if strings.Join(codes, " ") != want {
		t.Errorf("notices: %v, want %s", codes, want)
	}
	if f.Usable(0, 3) || f.Usable(1, 0) || !f.Usable(0, 0) {
		t.Error("usable marks")
	}
	for _, n := range f.Notices {
		if strings.Contains(n.String(), "example") || strings.Contains(n.String(), "11111111") {
			t.Errorf("notice leaks an address or UUID: %s", n)
		}
	}
}

// TestParseErrors — ленту нельзя применить: код ошибки, а не частичный результат.
func TestParseErrors(t *testing.T) {
	good := string(fixture(t, "native-v1-inactive.json"))
	cases := map[string]struct{ body, code string }{
		"not json":   {"{", coreerr.FeedJSONInvalid},
		"wrong type": {strings.Replace(good, `"active": false`, `"active": "no"`, 1), coreerr.FeedJSONInvalid},
		"schema 2":   {strings.Replace(good, `"schema_version": 1`, `"schema_version": 2`, 1), coreerr.FeedSchemaUnsupported},
		"dns":        {strings.Replace(good, `"dns": "tunnel"`, `"dns": "system"`, 1), coreerr.FeedRequirementUnknown},
		"ipv6":       {strings.Replace(good, `"ipv6": "block_unless_tunneled"`, `"ipv6": "allow"`, 1), coreerr.FeedRequirementUnknown},
	}
	for name, c := range cases {
		_, err := Parse([]byte(c.body))
		if got := coreerr.Code(err); got != c.code {
			t.Errorf("%s: code %q, want %q (%v)", name, got, c.code, err)
		}
	}
}

// TestParseInvalidEndpoint — вход без порта или учётных данных остаётся в ленте с замечанием endpoint_invalid.
func TestParseInvalidEndpoint(t *testing.T) {
	body := string(fixture(t, "native-v1-app-trojan-pinned.json"))
	body = strings.Replace(body, `"port": 8443,`, `"port": 0,`, 1)
	f, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Notices) != 1 || f.Notices[0].Code != NoticeEndpointInvalid || f.Notices[0].EndpointID != "trojan-ws" || f.Usable(0, 2) {
		t.Errorf("notices: %v", f.Notices)
	}
	// UoT другой версии или не у Shadowsocks — замечание, а не подстановка v2.
	peer := string(fixture(t, "native-v1-app-awg-peer.json"))
	for name, body := range map[string]string{
		"version 3": strings.Replace(peer, `"udp_over_tcp": 2`, `"udp_over_tcp": 3`, 1),
		"trojan":    strings.Replace(peer, `"path": "/t"`, `"path": "/t", "udp_over_tcp": 2`, 1),
	} {
		f, err := Parse([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Notices) != 1 || f.Notices[0].Code != NoticeEndpointInvalid || !strings.Contains(f.Notices[0].Value, "udp_over_tcp") {
			t.Errorf("%s: notices %v", name, f.Notices)
		}
	}
}

// Salamander и смена портов Hysteria2: незнакомый тип обфускации, пустой диапазон или поля не у Hysteria2 — замечание
// endpoint_invalid (вход не подключается без обфускации), правильные поля разбираются.
func TestParseHysteria2ObfsHop(t *testing.T) {
	const hy = `{"id": "hysteria2", "protocol": "hysteria2", "port": 25000, "host": "203.0.113.7", "network": "udp",
		"security": "tls", "server_name": "a.b.example.com", %s}`
	feed := func(extra string) string {
		return `{"schema_version": 1, "active": true, "requirements": {"kill_switch": true, "dns": "tunnel",
			"ipv6": "block_unless_tunneled", "certificate_verification": true}, "nodes": [{"name": "de-1", "endpoints": [
			{"device_uuid": "u", "engine": "xray", "profile": "hysteria2", "credential": "u", "endpoint": ` +
			strings.Replace(hy, "%s", extra, 1) + `}]}]}`
	}
	f, err := ParseStrict([]byte(feed(`"obfs": {"type": "salamander", "password": "0123456789abcdef"},
		"hop": {"from": 20000, "to": 32767, "except": [21000, 30000], "interval": 30}`)))
	if err != nil {
		t.Fatal(err)
	}
	c := f.Config.Nodes[0].Endpoints[0].Endpoint
	if len(f.Notices) != 0 || c.Obfs == nil || c.Obfs.Password != "0123456789abcdef" || c.Hop == nil || c.Hop.From != 20000 ||
		c.Hop.To != 32767 || c.Hop.Interval != 30 || !slices.Equal(c.Hop.Except, []int{21000, 30000}) {
		t.Fatalf("parsed %+v, notices %v", c, f.Notices)
	}
	for name, extra := range map[string]string{
		"gecko":    `"obfs": {"type": "gecko", "password": "0123456789abcdef"}`,
		"short":    `"obfs": {"type": "salamander", "password": "abc"}`,
		"range":    `"hop": {"from": 30000, "to": 30000, "except": [], "interval": 30}`,
		"interval": `"hop": {"from": 20000, "to": 30000, "except": [], "interval": 1}`,
		// Исключений нет в ленте (панель старше 27.10.2026): порты других служб ноды неизвестны.
		"no except":      `"hop": {"from": 20000, "to": 30000, "interval": 30}`,
		"except order":   `"hop": {"from": 20000, "to": 30000, "except": [25000, 21000], "interval": 30}`,
		"except outside": `"hop": {"from": 20000, "to": 30000, "except": [19999], "interval": 30}`,
		"except all":     `"hop": {"from": 20000, "to": 20002, "except": [20000, 20001], "interval": 30}`,
	} {
		f, err := Parse([]byte(feed(extra)))
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Notices) != 1 || f.Notices[0].Code != NoticeEndpointInvalid || f.Usable(0, 0) {
			t.Errorf("%s: notices %v", name, f.Notices)
		}
	}
	trojan := strings.Replace(feed(`"hop": {"from": 20000, "to": 30000, "except": [], "interval": 30}`), `"protocol": "hysteria2"`, `"protocol": "trojan"`, 1)
	if f, _ := Parse([]byte(trojan)); len(f.Notices) != 1 || !strings.Contains(f.Notices[0].Value, "only for hysteria2") {
		t.Errorf("hop on trojan: %v", f.Notices)
	}
}

// TestAppsBlockFields — blocked и kill_switch ленты; их нет (панель старше 26.10.2026) — пусто и выключено, с
// замечанием apps_block_missing, а не молча.
func TestAppsBlockFields(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-trojan-pinned.json"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseStrict(b)
	if err != nil {
		t.Fatal(err)
	}
	a := f.Config.Settings.Routing.Apps
	if a.Blocked == nil || a.KillSwitch == nil || len(a.BlockedApps()) != 0 || a.KillSwitchOn() {
		t.Fatalf("apps: %+v", a)
	}
	for _, n := range f.Notices {
		if n.Code == NoticeAppsBlockMissing {
			t.Fatalf("unexpected notice %v", n)
		}
	}
	old := strings.Replace(string(b), `"list": [],
        "blocked": [],
        "kill_switch": false`, `"list": []`, 1)
	f, err = Parse([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	if a := f.Config.Settings.Routing.Apps; len(a.BlockedApps()) != 0 || a.KillSwitchOn() || a.BlockedApps() == nil {
		t.Fatalf("old panel: %+v", a)
	}
	if !slices.ContainsFunc(f.Notices, func(n Notice) bool { return n.Code == NoticeAppsBlockMissing }) {
		t.Fatalf("no apps_block_missing notice: %v", f.Notices)
	}
}
