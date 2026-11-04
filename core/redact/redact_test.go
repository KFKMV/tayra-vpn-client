package redact

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestLine — шаблоны из Ф1-12 плана: IP, UUID, SNI, токены и ключи не доходят до журнала; служебные слова остаются.
func TestLine(t *testing.T) {
	in := "outbound/vless[ep-1]: connection to 203.0.113.7:443 via de.example.net sni www.example.com " +
		"uuid 11111111-2222-3333-4444-555555555555 key BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc " +
		"v6 [2001:db8::1]:8443 and fe80::1%wlan0 and ::1 url https://sub.example.com/sub/abcdef?x=1 " +
		"hex 0123456789abcdef0123 psk AwMDAwMDAwMDAwMDAwMDAw=="
	out := Line(in)
	for _, leak := range []string{"203.0.113", "example", "1111", "BwcH", "2001", "fe80", "::1", "abcdef", "0123456789", "AwMD"} {
		if strings.Contains(out, leak) {
			t.Errorf("leak %q in %q", leak, out)
		}
	}
	for _, keep := range []string{"outbound/vless[ep-1]", "connection to", "[ip]", "[host]", "[uuid]", "[secret]", "[url]"} {
		if !strings.Contains(out, keep) {
			t.Errorf("lost %q in %q", keep, out)
		}
	}
	if got := Line("tunnel started: node=de-1 endpoint=vless-reality flow=xtls-rprx-vision"); got !=
		"tunnel started: node=de-1 endpoint=vless-reality flow=xtls-rprx-vision" {
		t.Errorf("plain line changed: %q", got)
	}
}

// TestLineCases — общие примеры очистки (contract/redact/): redact_cases.json — копия примеров панели (VPN-system
// internal/clientreports/testdata/redact_cases.json, источник — панель), redact_cases_client.json — примеры клиента
// (стек Go сборки с -trimpath, пути Windows). Те же файлы читают redact_test.dart и RedactTest.kt. Метки у панели и
// выгрузки — виды панели ([ipv4], [ipv6], [key]); у ядра — [ip] и [secret]: ожидаемое панели сравнивается после
// coreMarks, у примеров клиента — своё поле expected_core.
func TestLineCases(t *testing.T) {
	for _, c := range readCases(t, "redact_cases.json") {
		if got, want := Line(c.Input), coreMarks(c.Expected); got != want {
			t.Errorf("panel case %q: Line(%q) = %q, want %q", c.Name, c.Input, got, want)
		}
	}
	for _, c := range readCases(t, "redact_cases_client.json") {
		if got := Line(c.Input); got != c.ExpectedCore {
			t.Errorf("client case %q: Line(%q) = %q, want %q", c.Name, c.Input, got, c.ExpectedCore)
		}
	}
}

type redactCase struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Expected string `json:"expected"`
	// ExpectedCore — итог ядра (только примеры клиента); Counts — замены выгрузки по видам (сверяет тест Dart).
	ExpectedCore string         `json:"expected_core"`
	Counts       map[string]int `json:"counts"`
}

// readCases — примеры из contract/redact/<name>; незнакомое поле — ошибка (опечатка не становится пропущенной
// проверкой).
func readCases(t *testing.T, name string) []redactCase {
	t.Helper()
	b, err := os.ReadFile("../../contract/redact/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Description string       `json:"description"`
		Cases       []redactCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(file.Cases) == 0 {
		t.Fatalf("%s: no cases", name)
	}
	return file.Cases
}

// coreMarks — ожидаемое панели в метках ядра: адрес IPv6 ядро заменяет вместе со скобками («[2001:db8::1]:443» —
// «[ip]:443»), IPv4 и IPv6 — одной меткой [ip], ключи — [secret].
func coreMarks(s string) string {
	return strings.NewReplacer("[[ipv6]]", "[ip]", "[ipv6]", "[ip]", "[ipv4]", "[ip]", "[key]", "[secret]").Replace(s)
}

// TestLineIPv6 — адрес IPv6 заменяется целиком, со скобками, в любой сокращённой форме; порт остаётся, как у IPv4.
// Строки — из журнала sing-box телефона (0.1.4): прежнее правило оставляло хвост адреса («[ip]ac43:a0aa]:443»).
func TestLineIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"dial tcp [2a00:1450:4010:c0e::64]:443: connect: network is unreachable":   "dial tcp [ip]:443: connect: network is unreachable",
		"open connection to [2a02:6b8::2:242]:443 using outbound/direct[direct]":   "open connection to [ip]:443 using outbound/direct[direct]",
		"dns [::1]:53 and [fe80::1%wlan0]:853":                                     "dns [ip]:53 and [ip]:853",
		"to [2606:4700::6815:314d]:443 and [2a02:6b8:c02:900:0:f001:ac43:a0aa]:80": "to [ip]:443 and [ip]:80",
		"bare 2001:db8::1d0 and ::1 and 2001:db8:: and fe80::1%wlan0 end":          "bare [ip] and [ip] and [ip] and [ip] end",
		"mapped ::ffff:192.0.2.1 and [::ffff:192.0.2.1]:443":                       "mapped [ip] and [ip]:443",
		"full 2001:0db8:0000:0000:0000:ff00:0042:8329.":                            "full [ip].",
		"ipv4 192.0.2.1:443 stays [ip]:443":                                        "ipv4 [ip]:443 stays [ip]:443",
		"addr:2001:db8::1 and 2001:db8::2: refused":                                "addr:[ip] and [ip]: refused",
		"time 20:13:22.942 and connect: refused, a::b:: and std::string":           "time 20:13:22.942 and connect: refused, a::b:: and std::string",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}
