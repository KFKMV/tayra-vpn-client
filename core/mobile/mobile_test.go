//go:build !windows

package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/coreinfo"
)

// TestInspectFeed — сводка настоящей ленты: все входы со статусом, без адресов, ключей и UUID.
func TestInspectFeed(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-trojan-pinned.json"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := InspectFeed(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"example.net", "example.com", "11111111-2222", "BwcHBwcH", "pppppppp", "AwMDAwMD"} {
		if strings.Contains(out, secret) {
			t.Errorf("summary leaks %q: %s", secret, out)
		}
	}
	var s FeedSummary
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range s.Endpoints {
		mark := ""
		if e.Choice {
			mark = "*"
		}
		got = append(got, e.Profile+mark+"="+e.Status)
	}
	want := "vless_reality= vless_xhttp= trojan*= hysteria2= amneziawg=device_key_required ss_shadowtls="
	if strings.Join(got, " ") != want {
		t.Errorf("statuses:\n %s\nwant\n %s", strings.Join(got, " "), want)
	}
	if !s.Active || !s.Pinned || s.ChoiceProtocol != "trojan" || len(s.Notices) != 0 {
		t.Errorf("summary: %+v", s)
	}

	// Незнакомый движок — engine_unsupported у входа и строка замечания.
	unknown := strings.Replace(string(b), `"engine": "sing-box"`, `"engine": "future-engine"`, 1)
	out, err = InspectFeed([]byte(unknown))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"status":"engine_unsupported"`) || !strings.Contains(out, "engine_unknown") {
		t.Errorf("unknown engine: %s", out)
	}
}

// TestInspectFeedError — ошибка с кодом в начале текста: так её разбирает служба Kotlin.
func TestInspectFeedError(t *testing.T) {
	_, err := InspectFeed([]byte("{"))
	if coreerr.Code(err) != coreerr.FeedJSONInvalid || !strings.HasPrefix(err.Error(), coreerr.FeedJSONInvalid+": ") {
		t.Errorf("error: %v", err)
	}
}

func TestEngines(t *testing.T) {
	out, err := Engines()
	if err != nil {
		t.Fatal(err)
	}
	var list []coreinfo.Engine
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) != 3 {
		t.Fatalf("engines: %s %v", out, err)
	}
	// Trojan у sing-box — явная замена с причиной (singbox.TrojanTakeover).
	if sb := list[1]; sb.Name != "sing-box" || len(sb.Takes) != 1 || sb.Takes[0].Profile != "trojan" || sb.Takes[0].Reason == "" {
		t.Errorf("sing-box takes: %+v", sb)
	}
	if Version() != CoreVersion {
		t.Error("version")
	}
}

type nopPlatform struct{}

func (nopPlatform) Protect(int32) bool             { return true }
func (nopPlatform) Resolve(string) (string, error) { return "", nil }
func (nopPlatform) Log(string, string)             {}
func (nopPlatform) ConnectionOwner(int32, string, int32, string, int32) (string, error) {
	return "", errors.New("no owner")
}

// TestStartOptions — параметры запуска разбираются строго: опечатка в имени поля — ошибка с кодом, а не значение
// по умолчанию.
func TestStartOptions(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-trojan-pinned.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range []string{`{"dns":"https://1.1.1.1/dns-query","endpont":"de-1/trojan-ws"}`, `not json`} {
		if _, err := Start(-1, b, opts, nopPlatform{}); coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
			t.Errorf("%s: %v", opts, err)
		}
	}
	plan, err := TunPlan(b)
	if err != nil || !strings.Contains(plan, `"address4":"172.19.0.1/30"`) || !strings.Contains(plan, `"legacy_routes":[`) {
		t.Errorf("plan: %s %v", plan, err)
	}
}

// TestDefaultEndpoint — выбор устройства первым; без него — первый запускаемый; пустая лента — no_usable_endpoint.
func TestDefaultEndpoint(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := read("native-v1-app-trojan-pinned.json")
	if k, err := DefaultEndpoint(b); err != nil || k != "de-1/trojan-ws" {
		t.Errorf("choice: %q %v", k, err)
	}
	noChoice := strings.ReplaceAll(string(b), `"choice_place": true`, `"choice_place": false`)
	if k, err := DefaultEndpoint([]byte(noChoice)); err != nil || k != "de-1/vless-reality" {
		t.Errorf("first: %q %v", k, err)
	}
	if _, err := DefaultEndpoint(read("native-v1-inactive.json")); coreerr.Code(err) != coreerr.NoUsableEndpoint {
		t.Errorf("inactive: %v", err)
	}
}

// TestInspectFeedChoice — отметки выбора по отдельности, место выбора и срок обновления — для подбора «Авто» службы.
func TestInspectFeedChoice(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-trojan-pinned.json"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := InspectFeed(b)
	if err != nil {
		t.Fatal(err)
	}
	var s FeedSummary
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatal(err)
	}
	if s.ChoiceCountry != "DE" || s.ChoiceCity != "Nuremberg" || s.UpdateMinutes != 1 || len(s.Fingerprint) != 32 {
		t.Errorf("summary: %+v", s)
	}
	var places, protocols []string
	for _, e := range s.Endpoints {
		if e.ChoicePlace {
			places = append(places, e.Key)
		}
		if e.ChoiceProtocol {
			protocols = append(protocols, e.Key)
		}
	}
	if len(places) == 0 || len(places) == len(s.Endpoints) || strings.Join(protocols, " ") != "de-1/trojan-ws" {
		t.Errorf("choice_place %v choice_protocol %v", places, protocols)
	}
	if s.Endpoints[0].CityLocal["ru"] != "Нюрнберг" {
		t.Errorf("city_local: %+v", s.Endpoints[0])
	}
}

// TestFeedFingerprint — порядок нод и отметки выбора отпечаток не меняют, параметры подключения — меняют.
func TestFeedFingerprint(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-trojan-pinned.json"))
	if err != nil {
		t.Fatal(err)
	}
	base, err := feedFingerprint(b)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	nodes := root["nodes"].([]any)
	nodes[0], nodes[len(nodes)-1] = nodes[len(nodes)-1], nodes[0]
	root["place_order"] = map[string]any{"rule": "panel"}
	root["choice"] = map[string]any{"place": nil, "protocol": "auto"}
	for _, n := range nodes {
		n.(map[string]any)["choice_place"] = true
	}
	reordered, _ := json.Marshal(root)
	if fp, err := feedFingerprint(reordered); err != nil || fp != base {
		t.Errorf("order and choice changed the fingerprint: %s %v", fp, err)
	}
	// Смена протокола — choice и settings.protocol: подключения те же, туннель не перестраивается; отпечаток настроек
	// тоже прежний. Смена маршрутизации — другой отпечаток ленты и настроек («Настройки применены»).
	baseSettings, err := settingsFingerprint(b)
	if err != nil || baseSettings == "" {
		t.Fatalf("settings fingerprint %q %v", baseSettings, err)
	}
	root["settings"].(map[string]any)["protocol"] = "auto"
	protocol, _ := json.Marshal(root)
	if fp, err := feedFingerprint(protocol); err != nil || fp != base {
		t.Errorf("a protocol change changed the fingerprint: %s %v", fp, err)
	}
	if fp, err := settingsFingerprint(protocol); err != nil || fp != baseSettings {
		t.Errorf("a protocol change changed the settings fingerprint: %s %v", fp, err)
	}
	root["settings"].(map[string]any)["lan_bypass"] = !root["settings"].(map[string]any)["lan_bypass"].(bool)
	routing, _ := json.Marshal(root)
	if fp, err := feedFingerprint(routing); err != nil || fp == base {
		t.Errorf("a routing change kept the fingerprint: %s %v", fp, err)
	}
	if fp, err := settingsFingerprint(routing); err != nil || fp == baseSettings {
		t.Errorf("a routing change kept the settings fingerprint: %s %v", fp, err)
	}
	changed := strings.Replace(string(b), `"port": 443`, `"port": 8443`, 1)
	if fp, err := feedFingerprint([]byte(changed)); err != nil || fp == base {
		t.Errorf("a new port kept the fingerprint: %s %v", fp, err)
	}
	if _, err := feedFingerprint([]byte("{")); coreerr.Code(err) != coreerr.FeedJSONInvalid {
		t.Errorf("bad json: %v", err)
	}
}

// ownerPlatform — служба, которая называет владельцем соединения заданные пакеты.
type ownerPlatform struct {
	nopPlatform
	answer string
	got    []any
}

func (o *ownerPlatform) ConnectionOwner(proto int32, src string, sport int32, dst string, dport int32) (string, error) {
	o.got = []any{proto, src, sport, dst, dport}
	return o.answer, nil
}

// TestConnectionOwner — владелец соединения через службу: протокол числом, адреса строками, пакеты через запятую;
// пустой ответ — ошибка (правило «Без интернета» к такому соединению не применяется, это видно в журнале ядра).
func TestConnectionOwner(t *testing.T) {
	o := &ownerPlatform{answer: "org.example.game, org.example.shared"}
	p := platform{o}
	pkgs, err := p.ConnectionOwner("udp", netip.MustParseAddrPort("172.19.0.1:40000"), netip.MustParseAddrPort("1.1.1.1:443"))
	if err != nil || !slices.Equal(pkgs, []string{"org.example.game", "org.example.shared"}) ||
		fmt.Sprint(o.got) != "[17 172.19.0.1 40000 1.1.1.1 443]" {
		t.Fatalf("owner: %v %v %v", pkgs, err, o.got)
	}
	o.answer = " , "
	if _, err := p.ConnectionOwner("tcp", netip.MustParseAddrPort("172.19.0.1:1"), netip.MustParseAddrPort("1.1.1.1:2")); err == nil {
		t.Fatal("no packages must be an error")
	}
	if _, err := p.ConnectionOwner("icmp", netip.AddrPort{}, netip.AddrPort{}); err == nil {
		t.Fatal("unknown network must be an error")
	}
}

// Параметры проверок блокировки — строго: незнакомое поле или пропущенное значение — tunnel_options_invalid, а не
// значение по умолчанию.
func TestBlockCheckOptionsStrict(t *testing.T) {
	good := `{"timeout_ms":5000,"neutral_address":"1.1.1.1:443","neutral_name":"one.one.one.one",` +
		`"transfer_url":"https://speed.cloudflare.com/__down?bytes=262144","transfer_bytes":262144,"stall_ms":4000,` +
		`"transfer_timeout_ms":15000}`
	for _, o := range []string{`{"timeout_ms":5000,"extra":1}`, `{"timeout_ms":5000}`, `not json`} {
		_, err := (&Tunnel{}).BlockCheck("de-1/x", o)
		if coreerr.Code(err) != coreerr.TunnelOptionsInvalid {
			t.Fatalf("%s: %v", o, err)
		}
	}
	// Верные параметры без туннеля — tunnel_closed (проверкам нечего проверять).
	if _, err := (&Tunnel{}).BlockCheck("de-1/x", good); coreerr.Code(err) != coreerr.TunnelClosed {
		t.Fatalf("no tunnel: %v", err)
	}
}
