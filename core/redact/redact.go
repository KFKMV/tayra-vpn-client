// Package redact — очистка строк журнала от параметров серверов (правила проекта, «Безопасность и приватность»):
// адреса IPv4 и IPv6, имена хостов, почта, UUID, ключи и пароли (base64 и hex от 16 знаков) заменяются метками. Через Line
// проходит всё, что приходит в журнал службы из движков (sing-box, Xray-core, amneziawg-go): их сообщения пишут адреса
// и имена сайтов, а журнал приложения их хранить не должен.
//
// Метки — явные («[ip]», «[host]», «[url]», «[email]», «[uuid]», «[secret]», «[user]» — имя личной папки в пути): по
// журналу видно, что значение было и его убрали.
package redact

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Порядок важен (Line): UUID, URL, почта и секреты — раньше адресов (в них бывают точки и двоеточия), IPv6 (ipv6) —
// раньше IPv4 (в IPv6 бывает IPv4 в конце: ::ffff:192.0.2.1), имена хостов (hosts) — последними.
var rules = []struct {
	re   *regexp.Regexp
	mark string
}{
	{regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), "[uuid]"},
	// URL целиком: в пути и запросе бывают токены (адрес ленты /sub/<токен>).
	{regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`), "[url]"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "[ip]"},
	// Почта (как у панели): адрес пользователя — не параметр сервера, но и в журнал поддержки он не нужен.
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`), "[email]"},
}

// secret — кандидат в ключ или пароль: base64 (стандартный и URL) или hex от 16 знаков. Заменяется, только если похож
// на случайный (есть цифра, обе буквы регистра или «=» в конце): так слова вроде xtls-rprx-vision остаются в журнале.
var secret = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

// errorClassName — имя класса исключения или ошибки из одних букв (UnknownHostException, OutOfMemoryError): не
// секрет, хоть в нём и обе буквы регистра. Без этого «java.net.UnknownHostException» в стеке службы Android
// становилось «[host].[secret]», и причина сбоя терялась.
var errorClassName = regexp.MustCompile(`^[A-Za-z]+(?:Exception|Error)$`)

// pathLike — путь из коротких частей строчными («/data/user/0/com» в пути приложения Android): не секрет, хоть в нём и
// есть цифра. У ключа base64 со «/» есть заглавные буквы.
var pathLike = regexp.MustCompile(`^/?[a-z0-9_-]{1,24}(?:/[a-z0-9_-]{1,24})+/?$`)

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

// Line — строка без адресов, имён хостов, UUID, секретов и имён личных папок.
func Line(s string) string {
	s = rules[0].re.ReplaceAllString(s, rules[0].mark)
	s = rules[1].re.ReplaceAllString(s, rules[1].mark)
	s = rules[3].re.ReplaceAllString(s, rules[3].mark)
	s = userDirs(s)
	s = secret.ReplaceAllStringFunc(s, func(m string) string {
		if randomLooking(m) && !errorClassName.MatchString(m) && !pathLike.MatchString(m) {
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

// Личные папки в путях (как redactUserDirs панели, VPN-system internal/clientreports; примеры — redact_cases.json):
// имя пользователя Windows, Linux или macOS — персональные данные, а путь к файлу остаётся в журнале (keepHost). Имя
// папки сразу после «Users» или «home» в корне пути заменяется на [user]: C:\Users\Eldar\AppData\Local\Tayra\Tayra.exe
// — C:\Users\[user]\AppData\Local\Tayra\Tayra.exe.
//   - Корень — «/» или «\» после начала текста, пробела, кавычки, «(», «=», «[», «,», «:» (диск C:, C:/, \\?\C:\) или
//     «$» (общий ресурс \\server\c$\Users\…); «Users» и «home» — в любом регистре, разделителей подряд — сколько угодно
//     (C:\\Users\\ в JSON).
//   - Имя — знаки, кроме разделителей, пробельных, скобок и запрещённых в именах Windows (" < > | : * ? [ ] ; , = +).
//     Имя с пробелами («Eldar Ivanov») заменяется целиком, только если после него идёт разделитель пути или, у пути в
//     двойных кавычках, закрывающая кавычка; иначе — до первого пробела (дальше — уже текст сообщения). [user] сам не
//     совпадает — повторная очистка ничего не меняет.
//   - Остаются системные папки: Public, Default, Default User, All Users (Windows) и Shared (macOS) — они ничьи.
//   - C:\ProgramData\…, C:\Program Files\… и /data/user/0/… — не личные папки и остаются как есть.
var userDirRe = regexp.MustCompile(`(?i)(?:^|[\t\n\v\f\r "'(=\[,:$])[\\/]+(?:users|home)[\\/]+(` + userNameChar + `+)`)

// userNameChar — знак имени личной папки (userDirRe и userByte — один набор).
const userNameChar = `[^\\/\t\n\v\f\r "<>|:*?\[\]();,=+]`

// systemProfiles — папки в Users и home, которые ничьи (сравнение без учёта регистра).
var systemProfiles = []string{"public", "default", "default user", "all users", "shared"}

func userByte(c byte) bool {
	return !strings.ContainsRune("\\/\t\n\v\f\r \"<>|:*?[]();,=+", rune(c))
}

// userNameEnd — конец имени, первое слово которого кончается в j: следующие слова через пробел входят в имя, только
// если за ними идёт разделитель пути или (quoted — путь в двойных кавычках) закрывающая кавычка.
func userNameEnd(s string, j int, quoted bool) int {
	for k := j; k < len(s) && s[k] == ' '; {
		w := k + 1
		for w < len(s) && userByte(s[w]) {
			w++
		}
		if w == k+1 {
			break
		}
		if w < len(s) && (s[w] == '\\' || s[w] == '/' || quoted && s[w] == '"') {
			return w
		}
		k = w
	}
	return j
}

// quotedPath — путь, корень которого в s[i], начат двойной кавычкой: она есть в том же слове до корня ("C:\…,
// path="/home/…).
func quotedPath(s string, i int) bool {
	for k := i; k >= 0 && !strings.ContainsRune(" \t\n\v\f\r", rune(s[k])); k-- {
		if s[k] == '"' {
			return true
		}
	}
	return false
}

// userDirs — имена личных папок меткой [user].
func userDirs(s string) string {
	var b strings.Builder
	prev := 0
	for _, m := range userDirRe.FindAllStringSubmatchIndex(s, -1) {
		i := m[2]
		if i < prev {
			continue
		}
		j := userNameEnd(s, m[3], quotedPath(s, m[0]))
		if slices.Contains(systemProfiles, strings.ToLower(s[i:j])) {
			continue
		}
		b.WriteString(s[prev:i])
		b.WriteString("[user]")
		prev = j
	}
	if prev == 0 {
		return s
	}
	b.WriteString(s[prev:])
	return b.String()
}

// hosts — имена хостов меткой [host]. Политика одна у панели (VPN-system internal/clientreports, keepHost), ядра,
// службы Android (Redact.kt) и выгрузки журнала (redact.dart); общие примеры — contract/redact/redact_cases.json (копия
// примеров панели). Имя — метки через точку (буквы любого алфавита, цифры, «_», дефис) с последней меткой из букв или
// punycode, в любом регистре: DNS регистр не различает. Остаётся только то, что узнаётся по виду строки (keepHost).
// Прежнее правило «последняя часть похожа на имя типа» оставляло «edge.example.CoM» и «node.example.Cloud» (аудит
// 03.11.2026).
func hosts(s string) string {
	matches := hostRe.FindAllStringSubmatchIndex(s, -1)
	if matches == nil {
		return s
	}
	code := codeSpans(s)
	var b strings.Builder
	last := 0
	for _, m := range matches {
		i, j := m[2], m[3]
		if keepHost(s, i, j, code) {
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString("[host]")
		last = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// hostLabel — метка имени: буквы любого алфавита, цифры, «_» (служебные имена _acme-challenge) и дефис не по краям.
const hostLabel = `[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?`

// hostRe — имя (группа 1) и знак после него (не буква, не цифра и не «_») или конец текста: \b в Go — только для
// латиницы, а имя бывает и кириллицей («пример.рф»).
var hostRe = regexp.MustCompile(`(?i)((?:` + hostLabel + `\.)+(?:xn--[a-z0-9-]{1,59}|\p{L}{2,63}))(?:[^\p{L}\p{N}_]|$)`)

// goFunc — имя функции в трассировке Go: путь пакета, (*Тип). и метод (с замыканиями .func1 и параметрами [...]).
const goFunc = `(?:[\w.~-]+/)*[\w.~-]+?\.(?:\(\*?[\w.\[\], ]+\)\.)?[\w.\[\]{},$-]+`

// codeRefs — места текста, где имена через точку — код, а не хосты: место — от начала группы 1 до конца совпадения.
// Те же выражения — у панели, в Redact.kt и redact.dart.
var codeRefs = []*regexp.Regexp{
	// Трассировка Java/Kotlin: at <класс.метод>(<файл>:<строка>), «Unknown Source», «Native Method», «SourceFile».
	regexp.MustCompile(`(?m)(?:^|[ \t])at ([\w$./<>-]+\((?:[\w$.-]+\.(?:java|kt|kts|scala|groovy)(?::\d+)?|Unknown Source(?::\d+)?|Native Method|SourceFile(?::\d+)?)\))`),
	// Трассировка Go: функция с аргументами во всю строку («main.main()», «pkg.(*T).M(0x…)», «(...)»).
	regexp.MustCompile(`(?m)^[ \t]*(` + goFunc + `\((?:(?:0x|\{|\.\.\.)[^()\n]*)?\))[ \t]*$`),
	// Трассировка Go: где запущена горутина.
	regexp.MustCompile(`(?m)^[ \t]*created by (` + goFunc + `(?:[ \t]+in goroutine [0-9]+)?)[ \t]*$`),
	// Путь к файлу: «/», «~/», «./», «../» или «C:\» в начале (не «//» — это адрес без схемы); метка [user] (userDirs) —
	// часть пути.
	regexp.MustCompile(`(?:^|[\s"'(=\[,])((?:~|\.{1,2})?/(?:[\w.@+~\\:-]|\[user\])(?:[\w.@+~/\\:-]|\[user\])*|[A-Za-z]:\\(?:[\w.@+~/\\:-]|\[user\])*)`),
}

var (
	// throwableRe — имя исключения или ошибки: пакет строчными, тип с окончанием Exception или Error
	// (java.net.UnknownHostException, *net.OpError) — зон DNS с такими окончаниями нет.
	throwableRe = regexp.MustCompile(`^(?:[a-z][a-z0-9_]*\.)+(?:[A-Z][\w$]*)?(?:Exception|Error)$`)
	// sharedLibRe — разделяемая библиотека (libbox.so): .so — и зона Сомали, поэтому только с lib в начале.
	sharedLibRe = regexp.MustCompile(`(?i)^lib[\w+-]*\.so$`)
)

// fileExtensions — последняя часть имени, при которой «a.b» — файл, а не хост (как FileExtensions панели; без учёта
// регистра). Только то, что не зона DNS: .so (Сомали), .zip и .app (gTLD) — настоящие зоны, их здесь нет. exe, dll и
// msi — файлы Windows (Tayra.exe, wintun.dll; решение владельца 03.11.2026).
var fileExtensions = []string{"apk", "conf", "dart", "dat", "db", "dll", "exe", "go", "gz", "java", "js", "json", "kt",
	"kts", "log", "msi", "toml", "txt", "xml", "yaml", "yml"}

// keepHost — имя s[i:j] не хост: внутри места кода (codeRefs), поле настроек после индекса (outbounds[0].tls),
// библиотека, имя исключения или файл.
func keepHost(s string, i, j int, code [][2]int) bool {
	for _, sp := range code {
		if sp[0] <= i && j <= sp[1] {
			return true
		}
	}
	if afterIndex(s, i) || sharedLibRe.MatchString(s[i:j]) {
		return true
	}
	// Вложенный тип (Foo$BarException) — имя до конца идентификатора.
	k := j
	for k < len(s) && (wordByte(s[k]) || s[k] == '$') {
		k++
	}
	if throwableRe.MatchString(s[i:k]) {
		return true
	}
	name := strings.ToLower(s[i:j])
	return slices.Contains(fileExtensions, name[strings.LastIndexByte(name, '.')+1:])
}

// codeSpans — места кода в s (codeRefs): от начала группы 1 до конца совпадения.
func codeSpans(s string) [][2]int {
	var all [][2]int
	for _, re := range codeRefs {
		for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
			all = append(all, [2]int{m[2], m[1]})
		}
	}
	return all
}

// afterIndex — имя сразу после индекса «[<цифры>].»: путь в настройках (outbounds[0].tls.server_name).
func afterIndex(s string, i int) bool {
	if i < 4 || s[i-1] != '.' || s[i-2] != ']' {
		return false
	}
	k := i - 3
	for k >= 0 && s[k] >= '0' && s[k] <= '9' {
		k--
	}
	return k >= 0 && k < i-3 && s[k] == '['
}
