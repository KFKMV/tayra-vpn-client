package singbox

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"

	"go4.org/netipx"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Теги конфига sing-box.
const (
	// TagVPN — выбор текущего входа (selector): правила маршрута с outbound "vpn" ведут сюда, смена входа — без
	// перезапуска TUN (Select).
	TagVPN = "vpn"
	// TagDirect — мимо VPN (правила "direct", final "direct"); сокеты защищены protect.
	TagDirect = "direct"
	// TagTUN — вход TUN.
	TagTUN = "tun"
	// TagDNS — DNS через туннель (решение Д8).
	TagDNS = "dns-tunnel"
	// TagNetworkDNS — DNS сети телефона под туннелем (TypeNetworkDNS, netdns.go): только для приложений «напрямую через
	// Tayra» (Spec.Direct), чтобы банки и карты получали ответы «своей страны», а не резолвера туннеля.
	TagNetworkDNS = "dns-network"
	// TypeBridge — выход sing-box к объекту движка в процессе (Xray-core, amneziawg-go), без портов на loopback.
	TypeBridge = "tayra-bridge"
)

// CertificateStore — корневые сертификаты, которым sing-box доверяет при проверке TLS входов (Trojan, TUIC, AnyTLS) и
// DoH-резолвера туннеля: "chrome" — Chrome Root Store, встроенный в sing-box (common/certificate/chrome.go, список CCADB
// «Included» Chrome без корней Китая, только TLS-серверы; у v1.14.3 — 96 корней, среди них ISRG Root X1 и X2 —
// сертификаты Let's Encrypt входов от панели). Значение явное, потому что умолчание sing-box на Android — store
// "system", а это AndroidCAStore: системные корни ВМЕСТЕ с установленными пользователем (common/certificate/
// system_android.c). Пользовательский корень (например, «Qaznet Trust»/ISCA, который в Казахстане требовали ставить
// для перехвата TLS) тогда принимался бы, и подмена на пути раскрыла бы пароль входа и содержимое туннеля. Встроенный
// список от телефона не зависит: ни пользовательских, ни добавленных производителем корней в нём нет. "mozilla" не
// выбран: отчёт CCADB Mozilla включает и корни только для почты (S/MIME), список шире (159 корней); размер сборки от
// выбора не меняется — оба списка в коде sing-box. Список меняется только с версией sing-box (docs/02-engines.md).
// Свой сертификат ноды (certificate ленты) по-прежнему заменяет хранилище для своего входа (std_client.go). Хранилище
// не загрузилось или sing-box взял другое — запуск отказывает (engine_start_failed, checkCertificateStore), отката к
// системному хранилищу нет. docs/03-storage-and-secrets.md, «Проверка сертификатов входов»; docs/07-configuration.md.
const CertificateStore = "chrome"

// DNSServer — резолвер DNS через туннель: DoH или UDP по IP-адресу (имя резолвера разрешать было бы нечем, кроме
// DNS сети телефона, — это была бы утечка имени, поэтому имя не принимается).
type DNSServer struct {
	// Type — https или udp.
	Type string
	Addr netip.AddrPort
	// Path — путь DoH (https).
	Path string
}

// ParseDNS — резолвер из значения настройки: «https://1.1.1.1/dns-query», «https://[2606:4700::1111]:443/dns-query»,
// «udp://1.1.1.1:53». Порт не указан — стандартный для схемы (443 и 53): это порт протокола, а не подстановка
// значения настройки. Путь DoH обязателен.
func ParseDNS(s string) (DNSServer, error) {
	bad := func(format string, args ...any) (DNSServer, error) {
		return DNSServer{}, coreerr.New(coreerr.TunnelOptionsInvalid, "dns server %q: "+format, append([]any{s}, args...)...)
	}
	u, err := url.Parse(s)
	if err != nil {
		return bad("%v", err)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return bad("host must be an IP address")
	}
	port := map[string]uint16{"https": 443, "udp": 53}[u.Scheme]
	if port == 0 {
		return bad("scheme must be https or udp")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return bad("port %q", p)
		}
		port = uint16(n)
	}
	d := DNSServer{Type: u.Scheme, Addr: netip.AddrPortFrom(ip, port), Path: u.Path}
	if d.Type == "https" && d.Path == "" {
		return bad("DoH path is required")
	}
	if d.Type == "udp" && d.Path != "" {
		return bad("udp server has no path")
	}
	if u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return bad("query, user and fragment are not allowed")
	}
	return d, nil
}

// Entry — вход ноды в конфиге: тег и исходящий путь адаптера.
type Entry struct {
	Tag      string
	Outbound engine.Outbound
}

// Spec — всё, из чего собирается конфиг sing-box туннеля.
type Spec struct {
	MTU          int
	Inet4, Inet6 netip.Prefix
	DNS          DNSServer
	// IPv6 — пускать IPv6 в туннель: нода выпускает по IPv6 (exit_ipv6) и вход его несёт. false — IPv6 в TUN
	// отклоняется, DNS — только A-записи (requirements.ipv6 = block_unless_tunneled).
	IPv6 bool
	// DirectIPv6 — у сети мимо туннеля есть путь IPv6 (проверка маршрута сокетом protect при запуске и смене сети,
	// core/tunnel, probeDirectIPv6): соединение IPv6 мимо VPN может дойти. false — пути нет (Wi-Fi без IPv6, IPv6 у
	// адаптера выключен) или проверки не было: соединения IPv6, которые ушли бы мимо VPN, отклоняются при установке
	// (IPv6Gate), а не после рукопожатия. Значение по умолчанию false — явное: IPv6 мимо VPN пускается, только когда
	// проверка его подтвердила.
	DirectIPv6 bool
	Routing    nativev1.Routing
	// TunnelNets — сети туннеля пользователя (peer.tunnel_net): всегда через VPN, даже внутри tun_exclude.
	TunnelNets []netip.Prefix
	Entries    []Entry
	Selected   string
	// Blocked — «Без интернета» (routing.apps.blocked): их соединения отклоняются первым правилом маршрута по владельцу
	// соединения (package_name → reject; владельца находит платформа, StartOptions.Owner). Пусто — правила нет и
	// владелец соединений не ищется.
	Blocked []string
	// Direct — приложения мимо VPN «напрямую через Tayra» (VPN-system docs/04, «Приложения мимо VPN: напрямую через
	// Tayra или скрыть VPN»): они в TUN, их соединения — direct, DNS — через сеть телефона (TagNetworkDNS). Пусто
	// (DirectApps{}) — правил нет.
	Direct DirectApps
	// LANBypass — «Доступ к локальной сети без VPN» (settings.lan_bypass). false — частные сети, которые для приложений
	// через VPN ушли бы в VPN, приложениям Direct закрыты (reject): выключенная настройка закрывает локальную сеть всем
	// приложениям в TUN (privateReject).
	LANBypass bool
	// CacheDir — папка кэша sing-box (cache.db; без неё sing-box не пишет журнал платформе). Файл удаляется при
	// каждом запуске: выбранный вход задаёт служба, а не сохранённое прошлое состояние.
	CacheDir string
	// LogLevel — уровень журнала sing-box (warn: подробности соединений с адресами не нужны).
	LogLevel string
	// SystemTun — TUN и маршруты создаёт сам sing-box (Windows: Wintun, вшитый в sing-tun; docs/08-windows-architecture.md,
	// «Туннель»). nil — TUN по готовому дескриптору службы и маршруты системы (Android, VpnService.Builder): в конфиге
	// тогда нет ни auto_route, ни имени интерфейса — конфиг Android от этого поля не меняется.
	SystemTun *SystemTun
}

// SystemTun — TUN, который создаёт sing-box: имя адаптера, маршруты мимо TUN и (только для живого теста) сети в TUN.
// auto_route: true и strict_route: false — всегда: kill switch на Windows — своя прослойка WFP службы
// (core/winsvc/firewall), а не strict_route sing-box (решение 30.10.2026, docs/08).
type SystemTun struct {
	// InterfaceName — имя адаптера в системе («Tayra»).
	InterfaceName string
	// RouteExclude — сети мимо TUN (route_exclude_address): tun_exclude ленты без сетей, которые идут в TUN всегда
	// (сеть TUN, peer.tunnel_net; tunnel.windowsRoutes).
	RouteExclude []string
	// RouteAddress — сети в TUN (route_address); пусто — весь IPv4 и IPv6 (обычная работа). Непустое — только живой тест на
	// раннере CI: туннель забирает лишь тестовые сети, а не сеть всей машины.
	RouteAddress []string
	// DNSMode — dns_mode входа TUN: "" — умолчание sing-tun при auto_route (hijack: DNS адаптера — адрес в сети TUN,
	// 172.19.0.2, его запросы перехватывает правило hijack-dns); "disabled" — только живой тест на раннере CI: DNS системы
	// раннера в TUN не уходит.
	DNSMode string
}

// DirectApps — приложения «напрямую через Tayra» в TUN: при bypass — Packages (direct только их соединения), при only —
// Others: direct все приложения с известным владельцем соединения, кроме Except (через VPN, «Без интернета», своё
// приложение). Владелец не нашёлся (Platform.ConnectionOwner) — соединение не считается «напрямую» и идёт по остальным
// правилам, то есть в VPN, а не мимо него (строка журнала — platform.ownerMiss).
type DirectApps struct {
	Packages []string
	Others   bool
	Except   []string
}

// Active — есть приложения «напрямую через Tayra».
func (d DirectApps) Active() bool { return len(d.Packages) > 0 || d.Others }

// match — условие правила sing-box «соединение приложения Direct» и extra (условия, «и»); действие (action, outbound,
// server) вызывающий ставит в верхний уровень результата. Others — логическое «и»: владелец известен
// (package_name_regex «.») и он не из Except.
func (d DirectApps) match(extra map[string]any) map[string]any {
	if !d.Others {
		r := map[string]any{"package_name": d.Packages}
		maps.Copy(r, extra)
		return r
	}
	sub := []any{map[string]any{"package_name_regex": []string{"."}}}
	if len(d.Except) > 0 {
		sub = append(sub, map[string]any{"package_name": d.Except, "invert": true})
	}
	if len(extra) > 0 {
		sub = append(sub, extra)
	}
	return map[string]any{"type": "logical", "mode": "and", "rules": sub}
}

// PrivateNets — частные и служебные сети: те же, что исключает «Доступ к локальной сети без VPN» на панели
// (VPN-system tunnelnet, docs/04, «Как настройки попадают на устройство»).
var PrivateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// privateReject — частные сети, закрытые приложениям «напрямую через Tayra» при выключенном «Доступе к локальной сети
// без VPN»: PrivateNets без сетей, которые лента и для приложений через VPN выпускает напрямую (tun_exclude и сети
// правил direct — записи «Мимо VPN» вроде принтера 192.168.1.0/24). Что приложениям через VPN ушло бы в VPN (нода
// частные сети отклоняет), приложениям «напрямую» не нужно в VPN вовсе — им reject. Включённая настройка — пусто: эти
// сети тогда в tun_exclude и в TUN не попадают.
func privateReject(s Spec) ([]string, error) {
	if s.LANBypass {
		return nil, nil
	}
	var b netipx.IPSetBuilder
	for _, p := range PrivateNets {
		b.AddPrefix(p)
	}
	direct := slices.Clone(s.Routing.TunExclude)
	for _, r := range s.Routing.Rules {
		if r.Outbound == "direct" {
			direct = append(direct, r.IPCIDR...)
		}
	}
	for _, c := range direct {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "routing network %q", c)
		}
		b.RemovePrefix(p.Masked())
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "private networks")
	}
	out := []string{}
	for _, p := range set.Prefixes() {
		out = append(out, p.String())
	}
	return out, nil
}

// Config — конфиг sing-box (JSON-форма). Порядок правил маршрута:
//  0. «Без интернета» (Blocked) — reject по package_name, до всего остального (и до DNS: их запросы имён тоже
//     отклоняются);
//  1. шлюз IPv6 (ipv6Gate) — до sniff, то есть до рукопожатия TCP с приложением: туннель без IPv6 отклоняет любое
//     соединение IPv6, а при IPv6 в туннеле без IPv6 у сети мимо него (DirectIPv6 false) — те, что ушли бы мимо VPN;
//  2. sniff — имя сайта для правил domain_suffix;
//  3. DNS (протокол dns и порт 53) — перехват и разрешение через туннель (DoH по решению Д8);
//     затем порт 853 («Частный DNS» Android): на адреса сети TUN — reject, остальное — vpn;
//  4. сети туннеля пользователя → vpn; tun_exclude → direct (сюда пакеты обычно не доходят: служба исключает эти
//     сети из маршрутов TUN; правило — на случай, если дошли);
//  5. приложения «напрямую через Tayra» (Direct): при выключенном «Доступе к локальной сети» частные сети — reject
//     (privateReject), затем всё остальное этих приложений — direct; правила сайтов и списков к ним не применяются;
//  6. rules ленты по порядку (первое совпадение);
//  7. final ленты.
//
// DNS: всё через резолвер туннеля (TagDNS), кроме приложений Direct — их имена разрешает DNS сети телефона
// (TagNetworkDNS), без AAAA (как у имён мимо VPN, DirectAAAA). Если туннель несёт IPv6 (Spec.IPv6), AAAA-записи
// получают только имена, которые пойдут через VPN, — см. DirectAAAA.
func Config(s Spec) (map[string]any, error) {
	bad := func(format string, args ...any) (map[string]any, error) {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "sing-box config: "+format, args...)
	}
	if s.MTU < 1280 || s.MTU > 65535 {
		return bad("mtu %d", s.MTU)
	}
	if !s.Inet4.IsValid() || !s.Inet4.Addr().Is4() || !s.Inet6.IsValid() || !s.Inet6.Addr().Is6() {
		return bad("tun addresses %v %v", s.Inet4, s.Inet6)
	}
	if len(s.Entries) == 0 {
		return nil, coreerr.New(coreerr.NoUsableEndpoint, "no endpoints for the tunnel")
	}
	if s.CacheDir == "" || s.LogLevel == "" {
		return bad("cache dir and log level are required")
	}
	if t := s.SystemTun; t != nil {
		if t.InterfaceName == "" {
			return bad("system tun without an interface name")
		}
		for _, c := range append(slices.Clone(t.RouteExclude), t.RouteAddress...) {
			if _, err := netip.ParsePrefix(c); err != nil {
				return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "system tun route %q", c)
			}
		}
	}
	outbound := func(v string) (string, error) {
		switch v {
		case "vpn":
			return TagVPN, nil
		case "direct":
			return TagDirect, nil
		}
		return "", coreerr.New(coreerr.TunnelOptionsInvalid, "routing outbound %q is not vpn or direct", v)
	}
	final, err := outbound(s.Routing.Final)
	if err != nil {
		return nil, err
	}

	var tags []string
	outbounds := []any{map[string]any{"type": "direct", "tag": TagDirect}}
	var selected bool
	for _, e := range s.Entries {
		switch o := e.Outbound.(type) {
		case engine.Dialer:
			outbounds = append(outbounds, map[string]any{"type": TypeBridge, "tag": e.Tag, "ref": e.Tag})
		case engine.ConfigOutbound:
			list, err := o.SingBoxOutbounds(e.Tag)
			if err != nil {
				return nil, err
			}
			for _, x := range list {
				outbounds = append(outbounds, x)
			}
		default:
			return bad("outbound %s of type %T", e.Tag, e.Outbound)
		}
		tags = append(tags, e.Tag)
		selected = selected || e.Tag == s.Selected
	}
	if !selected {
		return nil, coreerr.New(coreerr.EndpointNotFound, "selected endpoint %q is not among the tunnel endpoints", s.Selected)
	}
	outbounds = append([]any{map[string]any{"type": "selector", "tag": TagVPN, "outbounds": tags,
		"default": s.Selected, "interrupt_exist_connections": true}}, outbounds...)

	rules := []any{}
	if len(s.Blocked) > 0 {
		// reject по умолчанию: TCP — сброс, UDP — ICMP «недоступно»: приложение сразу видит, что сети нет.
		rules = append(rules, map[string]any{"package_name": s.Blocked, "action": "reject"})
	}
	gate, _, err := ipv6Gate(s, final)
	if err != nil {
		return nil, err
	}
	rules = append(rules, gate...)
	rules = append(rules,
		map[string]any{"action": "sniff"},
		map[string]any{"type": "logical", "mode": "or", "rules": []any{
			map[string]any{"protocol": "dns"}, map[string]any{"port": 53}}, "action": "hijack-dns"},
	)
	// «Частный DNS» Android (DNS-over-TLS системы, порт 853). Автоматический режим пробует DoT на адрес DNS в сети TUN —
	// там его нет: отказ сразу, и система спрашивает обычный DNS на порт 53 (его перехватывает правило выше), а не ждёт
	// тайм-аута, набирая 172.19.0.2:853 мимо VPN (строка «direct … :853» в журнале). Строгий режим (имя сервера) — DoT
	// к этому серверу только через VPN, даже при правилах direct и final direct: имена не уходят в сеть телефона мимо
	// туннеля. Разрешает их тогда сервер «Частного DNS», а не резолвер VPN — это показывает «Проверка подключения»
	// (docs/07, «Проверка подключения»). После шлюза IPv6: туннель без IPv6 IPv6 и здесь не пропускает.
	rules = append(rules,
		map[string]any{"ip_cidr": []string{s.Inet4.Masked().String(), s.Inet6.Masked().String()}, "port": 853, "action": "reject"},
		map[string]any{"port": 853, "outbound": TagVPN})
	if len(s.TunnelNets) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": prefixStrings(s.TunnelNets), "outbound": TagVPN})
	}
	if len(s.Routing.TunExclude) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": s.Routing.TunExclude, "outbound": TagDirect})
	}
	var dnsRules []any
	if s.Direct.Active() {
		if !s.Direct.Others && slices.ContainsFunc(s.Direct.Packages, func(p string) bool { return slices.Contains(s.Blocked, p) }) {
			return bad("an app is both blocked and direct")
		}
		closed, err := privateReject(s)
		if err != nil {
			return nil, err
		}
		if len(closed) > 0 {
			r := s.Direct.match(map[string]any{"ip_cidr": closed})
			r["action"] = "reject"
			rules = append(rules, r)
		}
		r := s.Direct.match(nil)
		r["outbound"] = TagDirect
		rules = append(rules, r)
		// DNS этих приложений — сеть телефона; AAAA нет (как у имён мимо VPN: IPv6 под туннелем может не быть, aaaaRule).
		aaaa := s.Direct.match(map[string]any{"query_type": []string{"AAAA"}})
		aaaa["action"], aaaa["rcode"] = "predefined", "NOERROR"
		viaNet := s.Direct.match(nil)
		viaNet["action"], viaNet["server"] = "route", TagNetworkDNS
		dnsRules = append(dnsRules, aaaa, viaNet)
	}
	for i, r := range s.Routing.Rules {
		to, err := outbound(r.Outbound)
		if err != nil {
			return nil, err
		}
		if s.IPv6 && len(r.DomainSuffix) > 0 {
			dnsRules = append(dnsRules, aaaaRule(map[string]any{"domain_suffix": r.DomainSuffix}, to))
		}
		switch {
		case len(r.DomainSuffix) > 0 && len(r.IPCIDR) > 0:
			// Одно правило ленты с обоими списками — «или», как сервер собирает его для sing-box.
			rules = append(rules, map[string]any{"domain_suffix": r.DomainSuffix, "ip_cidr": r.IPCIDR, "outbound": to})
		case len(r.DomainSuffix) > 0:
			rules = append(rules, map[string]any{"domain_suffix": r.DomainSuffix, "outbound": to})
		case len(r.IPCIDR) > 0:
			rules = append(rules, map[string]any{"ip_cidr": r.IPCIDR, "outbound": to})
		default:
			return bad("routing rule %d has neither domain_suffix nor ip_cidr", i)
		}
	}

	dnsServer := map[string]any{"type": s.DNS.Type, "tag": TagDNS, "server": s.DNS.Addr.Addr().String(),
		"server_port": int(s.DNS.Addr.Port()), "detour": TagVPN}
	switch s.DNS.Type {
	case "https":
		dnsServer["path"] = s.DNS.Path
	case "udp":
	default:
		return bad("dns type %q", s.DNS.Type)
	}
	strategy := "ipv4_only"
	if s.IPv6 {
		// IPv6 есть в туннеле — оба вида записей, сначала IPv4 (так же ведёт себя сервер на нодах с двумя
		// семействами); значение явное. Для имён мимо VPN AAAA нет — правила dnsRules.
		strategy = "prefer_ipv4"
		if final == TagDirect {
			dnsRules = append(dnsRules, aaaaRule(map[string]any{}, TagDirect))
		}
	}
	servers := []any{dnsServer}
	if s.Direct.Active() {
		servers = append(servers, map[string]any{"type": TypeNetworkDNS, "tag": TagNetworkDNS})
	}
	dns := map[string]any{"servers": servers, "final": TagDNS, "strategy": strategy}
	if len(dnsRules) > 0 {
		dns["rules"] = dnsRules
	}
	return map[string]any{
		"log": map[string]any{"level": s.LogLevel, "timestamp": false},
		// Корни для проверки TLS — только встроенный список (CertificateStore), не AndroidCAStore телефона; корни
		// лабораторного теста (TrustRootForTest) — только в тестовом бинарнике.
		"certificate": certificateOptions(),
		"dns":         dns,
		"inbounds":    []any{tunInbound(s)},
		"outbounds":   outbounds,
		// auto_detect_interface — как у libbox на Android: каждый сокет sing-box наружу проходит через
		// AutoDetectInterfaceControl платформы, то есть через VpnService.protect (platform.go).
		"route": map[string]any{"rules": rules, "final": final, "auto_detect_interface": true},
		"experimental": map[string]any{"cache_file": map[string]any{"enabled": true, "path": "cache.db",
			"store_fakeip": false, "store_rdrc": false}},
	}, nil
}

// tunInbound — вход TUN. Стек gVisor: целиком в процессе, без слушающих сокетов (у стека system — TCP-порт на адресе
// TUN). SystemTun — ещё имя адаптера, auto_route и сети мимо TUN (Windows).
func tunInbound(s Spec) map[string]any {
	in := map[string]any{"type": "tun", "tag": TagTUN, "address": []string{s.Inet4.String(), s.Inet6.String()}, "mtu": s.MTU,
		"stack": "gvisor"}
	if t := s.SystemTun; t != nil {
		in["interface_name"] = t.InterfaceName
		in["auto_route"] = true
		// strict_route выключен явно: блокировку мимо туннеля держит WFP службы (kill switch), а не sing-box.
		in["strict_route"] = false
		if len(t.RouteExclude) > 0 {
			in["route_exclude_address"] = t.RouteExclude
		}
		if len(t.RouteAddress) > 0 {
			in["route_address"] = t.RouteAddress
		}
		if t.DNSMode != "" {
			in["dns_mode"] = t.DNSMode
		}
	}
	return in
}

// aaaaRule — правило DNS для AAAA-запросов имён правила маршрута rule (пусто — все оставшиеся имена, final) с
// направлением to. direct — пустой ответ NOERROR (записей AAAA нет): IPv6 сети телефона под туннелем может не быть
// (Wi-Fi без IPv6 — частый случай), а sing-box и не узнаёт имя сайта до соединения: правило domain_suffix срабатывает
// после рукопожатия TCP (sniff ждёт первых данных), и неудачный набор IPv6 мимо VPN («network is unreachable») для
// приложения — сброс уже открытого соединения, на IPv4 оно не переходит (Chrome показывает ошибку). IPv4 для прямого
// пути есть и в сетях только с IPv6: Android даёт его через 464XLAT (clatd). vpn — запрос идёт резолверу туннеля как
// обычно; правило нужно, чтобы следующее правило direct (менее глубокое имя) не забрало AAAA у этого. Порядок правил —
// как у правил маршрута (первое совпадение). docs/07-configuration.md, «Защита от утечек», «IPv6 и сайты мимо VPN».
func aaaaRule(rule map[string]any, to string) map[string]any {
	rule["query_type"] = []string{"AAAA"}
	if to == TagDirect {
		rule["action"], rule["rcode"] = "predefined", "NOERROR"
	} else {
		rule["action"], rule["server"] = "route", TagDNS
	}
	return rule
}

// DirectAAAA — как DNS туннеля отвечает на AAAA для имён мимо VPN, для журнала при запуске и переключении:
// "none" — туннель без IPv6, AAAA нет ни у одного имени (strategy ipv4_only); "dropped" — туннель с IPv6, у имён мимо VPN
// (правила domain_suffix → direct и final direct) AAAA нет, у остальных — есть (aaaaRule).
func DirectAAAA(s Spec) string {
	if !s.IPv6 {
		return "none"
	}
	return "dropped"
}

// Режимы шлюза IPv6 (IPv6Gate) — для журнала при запуске и смене сети.
const (
	// GateOff — шлюза нет: у сети мимо туннеля есть IPv6 (DirectIPv6), соединения IPv6 идут по правилам как обычно.
	GateOff = "off"
	// GateAll — туннель без IPv6 (нода не выпускает IPv6): любое соединение IPv6 отклоняется при установке.
	GateAll = "all"
	// GateDirectNetworks — у сети мимо туннеля IPv6 нет: при установке отклоняются соединения IPv6 к сетям мимо VPN
	// (tun_exclude, правила ip_cidr → direct, приложения «напрямую через Tayra»); остальные идут через VPN.
	GateDirectNetworks = "direct_networks"
	// GateExceptVPNNetworks — у сети мимо туннеля IPv6 нет, а мимо VPN идут сайты по имени (правило domain_suffix →
	// direct) или всё остальное (final direct): имени сайта до соединения не узнать, поэтому при установке отклоняется
	// любое соединение IPv6, кроме сетей через VPN (правила ip_cidr → vpn, сети туннеля пользователя, порт 853).
	GateExceptVPNNetworks = "except_vpn_networks"
)

// IPv6Gate — режим шлюза IPv6 этого Spec (GateOff, GateAll, GateDirectNetworks, GateExceptVPNNetworks); неверная лента —
// пустая строка (Config тогда отказывает с кодом).
func IPv6Gate(s Spec) string {
	_, mode, err := ipv6Gate(s, s.Routing.Final)
	if err != nil {
		return ""
	}
	return mode
}

// ipv6Gate — правила маршрута для IPv6 до sniff (и до DNS-правил). Зачем до sniff: стек gVisor TUN отвечает на SYN
// приложения только после решения маршрута, а sniff читает первые данные — значит, рукопожатие TCP с приложением к этому
// времени уже завершено. Правило, сработавшее до sniff, решает по SYN (PreMatch sing-box): reject — TCP RST вместо
// SYN-ACK (UDP — ICMP «недоступно»), и приложение сразу переходит на IPv4 (Happy Eyeballs). Набор мимо VPN, который
// отказал уже после рукопожатия («network is unreachable», у Windows — WSAENETUNREACH на закрытом IPv6 сокета protect),
// для приложения — сброс открытого соединения, и на IPv4 оно не переходит (полевой журнал Windows 0.9.3+25, 08.11.2026:
// Chrome «Соединение было неожиданно прервано», при final direct — «нет интернета»). AAAA для имён мимо VPN DNS туннеля
// и так не отдаёт (aaaaRule), но приложение может разрешить имя само (DoH браузера, «Частный DNS» Android).
//
// Правила:
//   - туннель без IPv6 (!IPv6) — DNS на порт 53 по IPv6 — перехват (как и раньше: его отвечает sing-box), остальное
//     IPv6 — reject (GateAll);
//   - IPv6 в туннеле и у сети мимо туннеля (DirectIPv6) — правил нет (GateOff);
//   - IPv6 в туннеле, у сети мимо туннеля его нет — для адреса IPv6 повторяется порядок основных правил, решаемых по
//     адресу, порту и владельцу соединения: перехват DNS, порт 853 (на адрес TUN — reject, остальное — vpn), сети
//     туннеля пользователя — vpn, tun_exclude — reject, приложения «напрямую через Tayra» — reject, правила ip_cidr ленты
//     по порядку: vpn — vpn, direct — reject. Правило domain_suffix по SYN не решить (имени нет): после правила
//     domain_suffix → direct каждое следующее правило сетей и final — reject, ведь соединение могло быть к этому
//     сайту; final direct — тоже reject (GateExceptVPNNetworks). Иначе — то, что дошло до конца шлюза, идёт по основным
//     правилам, и мимо VPN оно там уже не уйдёт (GateDirectNetworks).
//
// Итог: при IPv6 в туннеле без IPv6 у сети мимо него соединение IPv6 мимо VPN не набирается вовсе — оно отклоняется
// при установке или идёт через VPN. docs/07-configuration.md, «IPv6 и сайты мимо VPN».
func ipv6Gate(s Spec, final string) ([]any, string, error) {
	dns := map[string]any{"ip_version": 6, "port": 53, "action": "hijack-dns"}
	if !s.IPv6 {
		return []any{dns, map[string]any{"ip_version": 6, "action": "reject"}}, GateAll, nil
	}
	if s.DirectIPv6 {
		return nil, GateOff, nil
	}
	rules := []any{dns,
		map[string]any{"ip_version": 6, "ip_cidr": []string{s.Inet6.Masked().String()}, "port": 853, "action": "reject"},
		map[string]any{"ip_version": 6, "port": 853, "outbound": TagVPN}}
	nets := func(cidrs []string, what string) ([]string, error) {
		var out []string
		for _, c := range cidrs {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "%s %q", what, c)
			}
			if p.Addr().Is6() && !p.Addr().Is4In6() {
				out = append(out, p.Masked().String())
			}
		}
		return out, nil
	}
	n, err := nets(prefixStrings(s.TunnelNets), "tunnel net")
	if err != nil {
		return nil, "", err
	}
	if len(n) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": n, "outbound": TagVPN})
	}
	n, err = nets(s.Routing.TunExclude, "routing tun_exclude")
	if err != nil {
		return nil, "", err
	}
	if len(n) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": n, "action": "reject"})
	}
	if s.Direct.Active() {
		r := s.Direct.match(map[string]any{"ip_version": 6})
		r["action"] = "reject"
		rules = append(rules, r)
	}
	byName := false
	for i, r := range s.Routing.Rules {
		n, err := nets(r.IPCIDR, fmt.Sprintf("routing rule %d network", i))
		if err != nil {
			return nil, "", err
		}
		if len(n) > 0 {
			if r.Outbound == "direct" || byName {
				rules = append(rules, map[string]any{"ip_cidr": n, "action": "reject"})
			} else {
				rules = append(rules, map[string]any{"ip_cidr": n, "outbound": TagVPN})
			}
		}
		if len(r.DomainSuffix) > 0 && r.Outbound == "direct" {
			byName = true
		}
	}
	if final == TagDirect || byName {
		rules = append(rules, map[string]any{"ip_version": 6, "action": "reject"})
		return rules, GateExceptVPNNetworks, nil
	}
	return rules, GateDirectNetworks, nil
}

func prefixStrings(p []netip.Prefix) []string {
	out := make([]string, len(p))
	for i, x := range p {
		out[i] = x.String()
	}
	return out
}

// EntryTag — тег входа в конфиге: «ep-<номер>» (без адресов и имён: теги попадают в журнал sing-box).
func EntryTag(i int) string { return fmt.Sprintf("ep-%d", i) }
