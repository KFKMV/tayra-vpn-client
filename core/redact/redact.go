// Package redact — очистка строк журнала от параметров серверов (правила проекта, «Безопасность и приватность»):
// адреса IPv4 и IPv6, имена хостов, UUID, ключи и пароли (base64 и hex от 16 знаков) заменяются метками. Через Line
// проходит всё, что приходит в журнал службы из движков (sing-box, Xray-core, amneziawg-go): их сообщения пишут адреса
// и имена сайтов, а журнал приложения их хранить не должен.
//
// Метки — явные («[ip]», «[host]», «[uuid]», «[secret]»): по журналу видно, что значение было и его убрали.
package redact

import (
	"net/netip"
	"regexp"
	"strings"
)

// Порядок важен (Line): UUID, URL и секреты — раньше адресов (в них бывают точки и двоеточия), IPv6 (ipv6) — раньше
// IPv4 (в IPv6 бывает IPv4 в конце: ::ffff:192.0.2.1) и имён.
var rules = []struct {
	re   *regexp.Regexp
	mark string
}{
	{regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), "[uuid]"},
	// URL целиком: в пути и запросе бывают токены (адрес ленты /sub/<токен>).
	{regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`), "[url]"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "[ip]"},
	// Имена хостов: метки через точку и домен верхнего уровня из букв.
	{regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`), "[host]"},
}

// secret — кандидат в ключ или пароль: base64 (стандартный и URL) или hex от 16 знаков. Заменяется, только если похож
// на случайный (есть цифра, обе буквы регистра или «=» в конце): так слова вроде xtls-rprx-vision остаются в журнале.
var secret = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

func randomLooking(s string) bool {
	var digit, upper, lower bool
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c == '=':
			return true
		}
	}
	return digit || upper && lower
}

// Line — строка без адресов, имён хостов, UUID и секретов.
func Line(s string) string {
	s = rules[0].re.ReplaceAllString(s, rules[0].mark)
	s = rules[1].re.ReplaceAllString(s, rules[1].mark)
	s = secret.ReplaceAllStringFunc(s, func(m string) string {
		if randomLooking(m) {
			return "[secret]"
		}
		return m
	})
	s = ipv6(s)
	s = rules[2].re.ReplaceAllString(s, rules[2].mark)
	return hosts(s)
}

// ipv6Candidate — то, что может быть адресом IPv6: hex, двоеточия и точки (IPv4 в конце), зона после «%», в квадратных
// скобках или без. Адрес ли это, решает netip.ParseAddr (ipv6): так адрес заменяется целиком, в любой сокращённой форме
// («2a00:1450:4010:c0e::64», «::1», «fe80::1%wlan0»), а время «20:13:22.942» и «connect:» остаются. Прежнее
// регулярное выражение обрывалось на «::» в середине адреса и оставляло в журнале хвост: «[ip]ac43:a0aa]:443».
var ipv6Candidate = regexp.MustCompile(`(?i)\[[0-9a-f:.]*:[0-9a-f:.]*(?:%[0-9a-z_.-]+)?\]|[0-9a-f:.]*:[0-9a-f:.]*(?:%[0-9a-z_.-]+)?`)

// ipv6 — адреса IPv6 меткой [ip]: в скобках — вместе со скобками («[2001:db8::1]:443» → «[ip]:443», порт остаётся, как
// у IPv4). Без скобок кандидат сначала очищается от того, что к адресу не относится: точки в конце (конец фразы),
// одиночного двоеточия в начале или в конце («addr:2001:db8::1», «2001:db8::1: refused»). Не адрес: «::» без скобок
// (в тексте это разделитель) и кандидат, приклеенный к слову («std::string» — «d::» после «t»).
func ipv6(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range ipv6Candidate.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		if s[start] != '[' {
			for end > start && s[end-1] == '.' {
				end--
			}
			if end-start > 1 && s[end-1] == ':' && s[end-2] != ':' {
				end--
			}
			if end-start > 1 && s[start] == ':' && s[start+1] != ':' {
				start++
			}
			if s[start:end] == "::" || start > 0 && wordByte(s[start-1]) || end < len(s) && wordByte(s[end]) {
				continue
			}
		}
		a := strings.TrimSuffix(strings.TrimPrefix(s[start:end], "["), "]")
		if i := strings.IndexByte(a, '%'); i >= 0 {
			a = a[:i]
		}
		if addr, err := netip.ParseAddr(a); err != nil || !addr.Is6() {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("[ip]")
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// hosts — имена хостов меткой [host], кроме имён типов и функций Go и protobuf, похожих на имена: «*proxyman.InboundConfig»
// (указатель), «conf.Build(» (вызов), «serial.TypedMessage», «java.io.IOException» (последняя часть — имя типа,
// [typeName]). Иначе
// причина ошибки движка («*proxyman.InboundConfig is not registered») терялась бы в журнале. Имя хоста в такой форме
// не бывает: домены верхнего уровня не CamelCase.
func hosts(s string) string {
	re := rules[3].re
	var b []byte
	last := 0
	for _, m := range re.FindAllStringIndex(s, -1) {
		if goIdent(s, m[0], m[1]) {
			continue
		}
		b = append(b, s[last:m[0]]...)
		b = append(b, rules[3].mark...)
		last = m[1]
	}
	if b == nil {
		return s
	}
	return string(append(b, s[last:]...))
}

func goIdent(s string, start, end int) bool {
	if start > 0 && s[start-1] == '*' {
		return true
	}
	if end < len(s) && s[end] == '(' {
		return true
	}
	name := s[start:end]
	return typeName(name[strings.LastIndexByte(name, '.')+1:])
}

// typeName — последняя часть похожа на имя типа, а не на зону: с заглавной, со строчными и ещё одной заглавной
// (InboundConfig, IOException) или не короче 5 знаков (Build, Exception). Зоны в журналах — строчными или ЗАГЛАВНЫМИ;
// «Example.Com» и «Example.Info» остаются хостами.
func typeName(tld string) bool {
	if len(tld) < 2 || tld[0] < 'A' || tld[0] > 'Z' {
		return false
	}
	var lower, upper bool
	for i := 1; i < len(tld); i++ {
		switch c := tld[i]; {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		}
	}
	return lower && (upper || len(tld) >= 5)
}
