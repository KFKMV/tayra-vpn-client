// Package blockcheck — проверки блокировки входа 1–6 и вывод (план #91, Ф2-3; VPN-system docs/19, «Определение
// блокировки по имени (SNI)», docs/12, «Резервные зоны TLS-входов»). Проверки идут мимо туннеля: сокеты защищает
// вызывающий (Env.DialTCP, Env.ListenUDP — VpnService.protect на Android), к тому же IP и порту, что и вход, меняется
// только имя в ClientHello. Пакет не знает ленты и туннеля: цель (Target) и окружение (Env) даёт core/tunnel.
//
// Что видно снаружи пакета — только коды: результат каждой проверки (ok, tls_error, reset, timeout, frozen, skipped),
// подробность из закрытого списка (detail: rst, eof, alert_112, cert…) и вывод. Адресов, имён и ключей в Report нет.
//
// Значений по умолчанию здесь нет: каждое значение Options передаёт служба (её значения — docs/07-configuration.md,
// «Проверки блокировок»), неверное — ошибка tunnel_options_invalid.
package blockcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// Результаты проверки — значения CheckResult.result отчёта (OpenAPI VPN-system, BlockReport).
const (
	ResultOK       = "ok"
	ResultTLSError = "tls_error"
	ResultReset    = "reset"
	ResultTimeout  = "timeout"
	ResultFrozen   = "frozen"
	ResultSkipped  = "skipped"
)

// Выводы — значения BlockReport.verdict.
const (
	VerdictIPPort     = "ip_port"
	VerdictOneName    = "one_name"
	VerdictNodeLabel  = "node_label"
	VerdictSNIZone    = "sni_zone"
	VerdictThrottling = "throttling"
	// VerdictProtocolReset — TCP (или QUIC) и рукопожатие TLS с рабочим именем проходят, а передача данных через сам
	// вход (проверка 6) обрывается: DPI узнаёт протокол по поведению (TLS внутри TLS у Trojan, AnyTLS, ShadowTLS) и
	// рвёт его после рукопожатия. Полевые отчёты 11–12.11.2026: Trojan, AnyTLS и ShadowTLS двух нод в двух сетях давали
	// «1:ok,2:ok,…,6:reset», а Reality, XHTTP и Hysteria2 тех же нод в то же время работали.
	VerdictProtocolReset = "protocol_reset"
	VerdictUndetermined  = "undetermined"
)

// Классы входа: от него зависит, какие проверки имеют смысл (docs/07, «Проверки блокировок»).
const (
	// ClassPanelTLS — TLS-вход от панели (Hysteria2, XHTTP, Trojan): имя `<случайная>.<метка ноды>.<зона>`, сертификат
	// на `*.<метка ноды>.<зона>`, на чужое имя нода отвечает ошибкой TLS (rejectUnknownSni). Все шесть проверок.
	ClassPanelTLS = "panel_tls"
	// ClassNamedTLS — TLS-вход со своим именем другой формы (входы установщика): меток ноды и зоны нет, 3 — пропуск.
	ClassNamedTLS = "named_tls"
	// ClassDonorTLS — имя чужого сайта (Reality, ShadowTLS v3): нода отдаёт рукопожатие сайта-донора. 3 — пропуск.
	ClassDonorTLS = "donor_tls"
	// ClassPlain — без имени в ClientHello (Shadowsocks, AmneziaWG, WireGuard…): только 1 (TCP) и 6.
	ClassPlain = "plain"
)

// Состояния нейтральных проверок (Report.Neutral): нужны ли они были и что показали.
const (
	NeutralNotNeeded   = "not_needed"
	NeutralZoneBlocked = "zone_blocked" // контрольное имя дошло, имя зоны — нет: DPI режет зону по SNI
	NeutralZonePasses  = "zone_passes"  // имя зоны дошло до нейтрального адреса: зону по SNI не режут
	NeutralUnreachable = "unreachable"  // нейтральный адрес не ответил и на контрольное имя: судить по нему нельзя
)

// Target — вход для проверок. Адрес и имена — только внутри пакета и core/tunnel, наружу не выходят.
type Target struct {
	Class string
	// Server — IP и порт входа (адрес, к которому подключается движок).
	Server netip.AddrPort
	// QUIC — TLS поверх QUIC (Hysteria2, TUIC): проверки 1–5 — рукопожатием QUIC.
	QUIC bool
	// UDP — вход только по UDP без TLS (AmneziaWG, WireGuard): проверку 1 без ответа сервера не провести — пропуск.
	UDP bool
	// Obfuscated — Hysteria2 с Salamander: нода отвечает только на пакеты с обфускацией, обычное рукопожатие QUIC
	// осталось бы без ответа и выглядело бы блокировкой. Проверки 1–5 пропускаются (obfuscated_udp), остаётся 6 —
	// передача через туннель.
	Obfuscated bool
	// ServerName — рабочее имя входа в ClientHello (у ClassDonorTLS — имя донора); "" — у ClassPlain.
	ServerName string
	ALPN       []string
	// OtherZone — «<метка ноды>.<зона>» другой зоны той же ноды из ленты (проверка 5); "" — другой зоны нет.
	OtherZone string
}

// Options — параметры проверок от службы; значения по умолчанию — docs/07, «Проверки блокировок».
type Options struct {
	// TimeoutMillis — срок одной проверки 1–5 (соединение и рукопожатие).
	TimeoutMillis int `json:"timeout_ms"`
	// NeutralAddress — нейтральный адрес «IP:порт» (без имени: его DNS тоже могут блокировать), к которому идут
	// проверки «то же имя — на чужой адрес».
	NeutralAddress string `json:"neutral_address"`
	// NeutralName — контрольное имя нейтрального адреса: на него адрес отвечает своим действующим сертификатом.
	NeutralName string `json:"neutral_name"`
	// TransferURL — адрес проверки 6 (передача данных через вход), отдаёт не меньше TransferBytes байт.
	TransferURL string `json:"transfer_url"`
	// TransferBytes — сколько байт тела ждёт проверка 6.
	TransferBytes int64 `json:"transfer_bytes"`
	// StallMillis — данных нет столько после начала ответа — «заморозка».
	StallMillis int `json:"stall_ms"`
	// TransferTimeoutMillis — срок проверки 6 целиком.
	TransferTimeoutMillis int `json:"transfer_timeout_ms"`
}

// Validate — ошибка tunnel_options_invalid, если значение не задано или вне допустимого.
func (o Options) Validate() error {
	switch {
	case o.TimeoutMillis < 100 || o.TimeoutMillis > 60_000:
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check timeout_ms %d (100..60000)", o.TimeoutMillis)
	case o.TransferTimeoutMillis < 100 || o.TransferTimeoutMillis > 120_000:
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check transfer_timeout_ms %d (100..120000)", o.TransferTimeoutMillis)
	case o.StallMillis < 50 || o.StallMillis >= o.TransferTimeoutMillis:
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check stall_ms %d (50..transfer_timeout_ms)", o.StallMillis)
	case o.TransferBytes < 1024 || o.TransferBytes > 16<<20:
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check transfer_bytes %d (1 KiB..16 MiB)", o.TransferBytes)
	case o.NeutralName == "":
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check neutral_name is required")
	}
	if _, err := netip.ParseAddrPort(o.NeutralAddress); err != nil {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check neutral_address must be IP:port")
	}
	if o.TransferURL == "" {
		return coreerr.New(coreerr.TunnelOptionsInvalid, "block check transfer_url is required")
	}
	return nil
}

// ErrNoTransfer — Env.Transfer: передать данные через вход сейчас нельзя (туннель закрыт, вход не в туннеле);
// проверка 6 — skipped с подробностью no_transfer.
var ErrNoTransfer = errors.New("transfer through the endpoint is not available")

// Env — окружение проверок: защищённые сокеты, DNS сети телефона и передача данных через вход.
type Env struct {
	// DialTCP — TCP-соединение мимо туннеля (сокет защищён). Ошибка с кодом protect_failed прерывает проверки.
	DialTCP func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	// ListenUDP — UDP-сокет мимо туннеля для QUIC (семейство — как у addr).
	ListenUDP func(ctx context.Context, addr netip.AddrPort) (net.PacketConn, error)
	// Transfer — GET url через сам вход (движок, его сокеты тоже защищены): проверка 6. ErrNoTransfer — пропуск.
	Transfer func(ctx context.Context, url string) (*http.Response, error)
	// RootCAs — корни для проверки сертификатов; nil — системные (на Android — хранилище системы).
	RootCAs *x509.CertPool
	// Label — случайная метка DNS для проверок 3–5 (crypto/rand; в тестах — своя).
	Label func() string
}

// Check — итог одной проверки (CheckResult отчёта) и подробность для журнала.
type Check struct {
	Check  int    `json:"check"`
	Result string `json:"result"`
	Bytes  *int64 `json:"bytes,omitempty"`
	Ms     *int64 `json:"ms,omitempty"`
	// Detail — подробность из закрытого списка (classify): в журнал службы, на панель не уходит.
	Detail string `json:"detail,omitempty"`
}

// Report — итог проверок входа: ровно шесть проверок по номеру, вывод и нейтральные проверки.
type Report struct {
	Class   string  `json:"class"`
	Checks  []Check `json:"checks"`
	Verdict string  `json:"verdict"`
	Neutral string  `json:"neutral"`
	Millis  int64   `json:"millis"`
}

func skipped(n int, detail string) Check {
	return Check{Check: n, Result: ResultSkipped, Detail: detail}
}

// Run — проверки 1–6 входа t (1–6 параллельно; нейтральные — после, только если от них зависит вывод) и вывод.
// Ошибка — неверные параметры или protect не удался (проверки мимо туннеля невозможны): тогда отчёта нет.
func Run(ctx context.Context, t Target, o Options, env Env) (Report, error) {
	if err := o.Validate(); err != nil {
		return Report{}, err
	}
	if env.DialTCP == nil || env.ListenUDP == nil || env.Transfer == nil || env.Label == nil {
		return Report{}, coreerr.New(coreerr.TunnelOptionsInvalid, "block check environment is incomplete")
	}
	switch t.Class {
	case ClassPanelTLS, ClassNamedTLS, ClassDonorTLS:
		if t.ServerName == "" {
			return Report{}, coreerr.New(coreerr.TunnelOptionsInvalid, "block check class %s needs a server name", t.Class)
		}
	case ClassPlain:
	default:
		return Report{}, coreerr.New(coreerr.TunnelOptionsInvalid, "block check class %q", t.Class)
	}
	start := time.Now()
	r := &runner{t: t, o: o, env: env, timeout: time.Duration(o.TimeoutMillis) * time.Millisecond}
	r.neutral = netip.MustParseAddrPort(o.NeutralAddress) // Validate уже проверил форму

	checks := make([]Check, 6)
	var wg sync.WaitGroup
	for i, f := range r.plan() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			checks[i] = f(ctx)
			checks[i].Check = i + 1
		}()
	}
	wg.Wait()
	if err := r.fatal(); err != nil {
		return Report{}, err
	}
	rep := Report{Class: t.Class, Checks: checks, Neutral: NeutralNotNeeded}
	rep.Verdict = Decide(t.Class, checks, NeutralNotNeeded)
	if needsNeutral(t.Class, checks) {
		rep.Neutral = r.neutralZone(ctx)
		if err := r.fatal(); err != nil {
			return Report{}, err
		}
		rep.Verdict = Decide(t.Class, checks, rep.Neutral)
	}
	rep.Millis = time.Since(start).Milliseconds()
	return rep, nil
}

type runner struct {
	t       Target
	o       Options
	env     Env
	timeout time.Duration
	neutral netip.AddrPort

	mu       sync.Mutex
	fatalErr error
}

// fail — ошибка, после которой отчёта нет (protect_failed): запоминается первая.
func (r *runner) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fatalErr == nil {
		r.fatalErr = err
	}
}

func (r *runner) fatal() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fatalErr
}

// plan — шесть проверок по номеру для класса входа (docs/07, «Проверки блокировок», таблица).
func (r *runner) plan() []func(context.Context) Check {
	t := r.t
	skip := func(detail string) func(context.Context) Check {
		return func(context.Context) Check { return skipped(0, detail) }
	}
	hello := func(addr netip.AddrPort, name func() string) func(context.Context) Check {
		return func(ctx context.Context) Check { return r.hello(ctx, addr, name(), t.QUIC) }
	}
	fixed := func(s string) func() string { return func() string { return s } }
	out := make([]func(context.Context) Check, 6)
	if t.Obfuscated {
		for i := range 5 {
			out[i] = skip("obfuscated_udp")
		}
		out[5] = r.transfer
		return out
	}
	// 1. TCP-соединение; у QUIC — проходит ли UDP: рукопожатие с контрольным именем (любой ответ сервера — да).
	switch {
	case t.QUIC:
		out[0] = func(ctx context.Context) Check {
			c := r.hello(ctx, t.Server, r.o.NeutralName, true)
			if c.Result == ResultTLSError {
				c.Result = ResultOK // ответ сервера, пусть и отказ по имени: UDP до него доходит
			}
			return c
		}
	case t.UDP:
		out[0] = skip("udp_without_answer")
	default:
		out[0] = r.tcp
	}
	switch t.Class {
	case ClassPanelTLS:
		label, zone, _ := SplitPanelName(t.ServerName) // класс назначен по SplitPanelName — форма верная
		out[1] = hello(t.Server, fixed(t.ServerName))
		out[2] = hello(t.Server, func() string { return r.env.Label() + "." + label + "." + zone })
		out[3] = hello(t.Server, func() string { return r.env.Label() + "." + r.env.Label() + "." + zone })
		if t.OtherZone != "" {
			out[4] = hello(t.Server, func() string { return r.env.Label() + "." + t.OtherZone })
		} else {
			out[4] = skip("no_other_zone")
		}
	case ClassNamedTLS, ClassDonorTLS:
		out[1] = hello(t.Server, fixed(t.ServerName))
		out[2] = skip("no_node_label")
		// 4. То же имя — на нейтральный адрес (TCP: по нему DPI видит имя так же): режут ли имя везде.
		out[3] = func(ctx context.Context) Check { return r.hello(ctx, r.neutral, t.ServerName, false) }
		// 5. Другое (контрольное) имя — на наш IP и порт: работают ли адрес и порт с другим именем.
		out[4] = hello(t.Server, fixed(r.o.NeutralName))
	default:
		for i := 1; i < 5; i++ {
			out[i] = skip("no_server_name")
		}
	}
	out[5] = r.transfer
	return out
}

// needsNeutral — вывод входа от панели зависит от нейтральных проверок: имя под меткой и имя под чужой меткой зоны
// не дошли (обрыв или тайм-аут), а другая зона ноды не ответила или её нет.
func needsNeutral(class string, c []Check) bool {
	if class != ClassPanelTLS || failed(c[0].Result) || c[1].Result == ResultOK || c[1].Result == ResultTLSError {
		return false
	}
	return failed(c[2].Result) && failed(c[3].Result) && !reached(c[4].Result)
}

// neutralZone — контрольное имя и случайное имя той же зоны — на нейтральный адрес (TCP). Контрольное не дошло —
// по адресу судить нельзя (unreachable).
func (r *runner) neutralZone(ctx context.Context) string {
	_, zone, _ := SplitPanelName(r.t.ServerName)
	var control, probe Check
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); control = r.hello(ctx, r.neutral, r.o.NeutralName, false) }()
	go func() {
		defer wg.Done()
		probe = r.hello(ctx, r.neutral, r.env.Label()+"."+r.env.Label()+"."+zone, false)
	}()
	wg.Wait()
	switch {
	case !reached(control.Result):
		return NeutralUnreachable
	case reached(probe.Result):
		return NeutralZonePasses
	default:
		return NeutralZoneBlocked
	}
}

func failed(result string) bool { return result == ResultReset || result == ResultTimeout }

// reached — сервер ответил: рукопожатием или ошибкой TLS (своим отказом, не обрывом).
func reached(result string) bool { return result == ResultOK || result == ResultTLSError }

// Decide — вывод по проверкам c (шесть, по номеру) и нейтральным проверкам; правило — docs/07, «Проверки
// блокировок». Чистая функция: её проверяют тесты на каждую причину.
func Decide(class string, c []Check, neutral string) string {
	if len(c) != 6 {
		return VerdictUndetermined
	}
	r1, r2, r3, r4, r5, r6 := c[0].Result, c[1].Result, c[2].Result, c[3].Result, c[4].Result, c[5].Result
	if failed(r1) {
		return VerdictIPPort
	}
	if class == ClassPlain {
		// Без имени нет рукопожатия, которое ответила бы сама нода (TCP мог принять и посредник): обрыв передачи у
		// такого входа — «не определено», а не «протокол узнан».
		if r6 == ResultFrozen {
			return VerdictThrottling
		}
		return VerdictUndetermined
	}
	switch {
	case r2 == ResultOK:
		// Рукопожатие с рабочим именем прошло — нода жива и имя не режут. Итог — по передаче через сам вход (6):
		// «заморозка» — замедление; обрыв — DPI узнал протокол после рукопожатия. Проверки 3–5 здесь не в счёт:
		// tls_error в 4 (у panel_tls — случайное имя под чужой меткой, у donor_tls — имя донора на нейтральный адрес) и
		// в 5 — ожидаемый ответ, а не признак блокировки (plan, комментарии к проверкам).
		switch r6 {
		case ResultFrozen:
			return VerdictThrottling
		case ResultReset:
			return VerdictProtocolReset
		}
		return VerdictUndetermined
	case !failed(r2):
		// Ошибка TLS от ноды на рабочее имя (сертификат, имя снято) или проверки не было — это не блокировка.
		return VerdictUndetermined
	}
	if class != ClassPanelTLS {
		switch {
		case reached(r5):
			return VerdictOneName
		case failed(r5):
			return VerdictIPPort
		}
		return VerdictUndetermined
	}
	switch {
	case r3 == ResultOK:
		return VerdictOneName
	case !failed(r3):
		return VerdictUndetermined
	case r4 == ResultTLSError:
		// Нода ответила отказом на имя под чужой меткой зоны: до неё зона доходит, режут метку ноды.
		return VerdictNodeLabel
	case !failed(r4):
		return VerdictUndetermined
	case reached(r5):
		// Другая зона на том же IP и порту проходит: режут зону по имени.
		return VerdictSNIZone
	case neutral == NeutralZoneBlocked:
		return VerdictSNIZone
	case neutral == NeutralZonePasses && failed(r5):
		// Зона по имени проходит на чужой адрес, а к нашему не доходит ни одно имя (TCP открывается): режут адрес.
		return VerdictIPPort
	}
	return VerdictUndetermined
}

// String — строка для журнала службы без адресов и имён: класс, вывод, итоги по номерам.
func (r Report) String() string {
	s := fmt.Sprintf("class=%s verdict=%s neutral=%s millis=%d checks=", r.Class, r.Verdict, r.Neutral, r.Millis)
	for i, c := range r.Checks {
		if i > 0 {
			s += ","
		}
		s += fmt.Sprintf("%d:%s", c.Check, c.Result)
		if c.Detail != "" {
			s += "(" + c.Detail + ")"
		}
	}
	return s
}
