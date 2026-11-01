package redact

import (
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

// TestLineKeepsGoTypeNames — имена типов и функций Go и protobuf остаются: без них причина ошибки движка теряется
// («*proxyman.InboundConfig is not registered» превращалась в «[host] is not registered»). Имена хостов — меткой.
func TestLineKeepsGoTypeNames(t *testing.T) {
	for in, want := range map[string]string{
		"xray: *proxyman.InboundConfig is not registered": "xray: *proxyman.InboundConfig is not registered",
		"failed in conf.Build(): bad field":               "failed in conf.Build(): bad field",
		"type xray.app.proxyman.InboundConfig unknown":    "type xray.app.proxyman.InboundConfig unknown",
		"serial.TypedMessage of de.example.net":           "serial.TypedMessage of [host]",
		"dial Node.Example.Com and node.example.COM":      "dial [host] and [host]",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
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
