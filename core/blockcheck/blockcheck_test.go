package blockcheck

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// Имена стенда: нода с меткой lbl1 в зоне zone-a.test и меткой lbl2 в зоне zone-b.test (вторая зона панели).
const (
	workName  = "w0rk.lbl1.zone-a.test"
	otherZone = "lbl2.zone-b.test"
)

// panelStand — нода (Xray, rejectUnknownSni) за DPI, нейтральный адрес за тем же DPI, адрес проверки 6.
type panelStand struct {
	node, neutral netip.AddrPort
	transfer      netip.AddrPort
	ca            *testCA
	d             *dpi
}

func newPanelStand(t *testing.T, rule func(string) action, freeze int64) panelStand {
	return newPanelStandTransfer(t, rule, &dpi{freezeAfter: freeze})
}

// newPanelStandTransfer — стенд, где передачу данных через вход (проверка 6) ведёт свой DPI transfer.
func newPanelStandTransfer(t *testing.T, rule func(string) action, transfer *dpi) panelStand {
	t.Helper()
	ca := newCA(t)
	d := &dpi{rule: rule}
	node := tlsServer(t, xrayTLS(t, ca, "*.lbl1.zone-a.test", "*.lbl2.zone-b.test"))
	neutral := tlsServer(t, plainTLS(t, ca, "neutral.test"))
	body := bigBody(t, ca, 256<<10)
	s := panelStand{node: d.front(t, node), neutral: d.front(t, neutral), ca: ca, d: d}
	// Передача данных идёт через свой DPI к «ноде», которая отдаёт тело.
	s.transfer = transfer.front(t, body)
	return s
}

func (s panelStand) run(t *testing.T, target Target) Report {
	t.Helper()
	rep, err := Run(context.Background(), target, testOptions(s.neutral), env(s.ca, s.transfer))
	if err != nil {
		t.Fatal(err)
	}
	t.Log(rep.String())
	if len(rep.Checks) != 6 {
		t.Fatalf("checks: %d", len(rep.Checks))
	}
	for i, c := range rep.Checks {
		if c.Check != i+1 {
			t.Fatalf("check %d has number %d", i+1, c.Check)
		}
	}
	return rep
}

func (s panelStand) target() Target {
	return Target{Class: ClassPanelTLS, Server: s.node, ServerName: workName, OtherZone: otherZone}
}

func results(r Report) string {
	var b []string
	for _, c := range r.Checks {
		b = append(b, c.Result)
	}
	return strings.Join(b, ",")
}

func suffix(s string) func(string) action {
	return func(sni string) action {
		if strings.HasSuffix(sni, s) {
			return rst
		}
		return pass
	}
}

// Шесть причин docs/19 на стенде с DPI: каждая даёт свой вывод.
func TestPanelVerdicts(t *testing.T) {
	cases := []struct {
		name    string
		rule    func(string) action
		freeze  int64
		mutate  func(*Target, panelStand)
		want    string
		results string
	}{
		{name: "nothing blocked", want: VerdictUndetermined, results: "ok,ok,ok,tls_error,ok,ok"},
		{name: "one name", rule: func(sni string) action {
			if sni == workName {
				return rst
			}
			return pass
		}, want: VerdictOneName, results: "ok,reset,ok,tls_error,ok,ok"},
		{name: "node label", rule: suffix(".lbl1.zone-a.test"), want: VerdictNodeLabel, results: "ok,reset,reset,tls_error,ok,ok"},
		{name: "zone by SNI, other zone answers", rule: suffix(".zone-a.test"), want: VerdictSNIZone,
			results: "ok,reset,reset,reset,ok,ok"},
		{name: "zone by SNI, no other zone: neutral address decides", rule: suffix(".zone-a.test"),
			mutate: func(tg *Target, _ panelStand) { tg.OtherZone = "" }, want: VerdictSNIZone,
			results: "ok,reset,reset,reset,skipped,ok"},
		{name: "zone dropped silently", rule: func(sni string) action {
			if strings.HasSuffix(sni, ".zone-a.test") {
				return drop
			}
			return pass
		}, want: VerdictSNIZone, results: "ok,timeout,timeout,timeout,ok,ok"},
		{name: "throttling after the first kilobytes", freeze: 16 << 10, want: VerdictThrottling,
			results: "ok,ok,ok,tls_error,ok,frozen"},
		{name: "port closed", mutate: func(tg *Target, _ panelStand) {
			tg.Server = closedPort(t)
		}, want: VerdictIPPort, results: "reset,reset,reset,reset,reset,ok"},
		{name: "TLS to the address cut, zone passes elsewhere", mutate: func(tg *Target, s panelStand) {
			tg.Server = (&dpi{rule: func(string) action { return rst }}).front(t, s.node)
		}, want: VerdictIPPort, results: "ok,reset,reset,reset,reset,ok"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newPanelStand(t, c.rule, c.freeze)
			tg := s.target()
			if c.mutate != nil {
				c.mutate(&tg, s)
			}
			rep := s.run(t, tg)
			if rep.Verdict != c.want {
				t.Fatalf("verdict %s, want %s (%s)", rep.Verdict, c.want, rep)
			}
			if got := results(rep); got != c.results {
				t.Fatalf("results %s, want %s", got, c.results)
			}
		})
	}
}

// Полевые отчёты 11–12.11.2026: Trojan, AnyTLS, ShadowTLS — «1:ok,2:ok,3:ok,4:tls_error,…,6:reset». TCP и рукопожатие
// с рабочим именем проходят (ошибка TLS в 4 — ожидаемый отказ ноды на чужое имя), а данные через вход DPI обрывает: он
// узнал протокол после рукопожатия. Вывод — «протокол узнан и оборван» (protocol_reset), а не «не определено».
func TestProtocolReset(t *testing.T) {
	cutAll := &dpi{rule: func(string) action { return rst }}
	s := newPanelStandTransfer(t, nil, cutAll)
	rep := s.run(t, s.target())
	if rep.Verdict != VerdictProtocolReset || results(rep) != "ok,ok,ok,tls_error,ok,reset" {
		t.Fatalf("panel_tls: %s", rep)
	}
	// Донор (ShadowTLS, Reality): то же — рукопожатие с именем донора проходит, передача обрывается.
	ca := newCA(t)
	donor := tlsServer(t, plainTLS(t, ca, "donor.test"))
	neutral := tlsServer(t, plainTLS(t, ca, "neutral.test"))
	body := bigBody(t, ca, 256<<10)
	rep, err := Run(context.Background(), Target{Class: ClassDonorTLS, Server: donor, ServerName: "donor.test"},
		testOptions(neutral), env(ca, (&dpi{rule: func(string) action { return rst }}).front(t, body)))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != VerdictProtocolReset || results(rep) != "ok,ok,skipped,tls_error,tls_error,reset" {
		t.Fatalf("donor_tls: %s", rep)
	}
}

// Неизвестное имя Xray с rejectUnknownSni: предупреждение TLS unrecognized_name (112), а не закрытие без ответа, —
// отличимо от обрыва DPI (VPN-system docs/19: «проверить, чем отвечает Xray на неизвестное имя»).
func TestXrayUnknownNameIsAnAlert(t *testing.T) {
	ca := newCA(t)
	node := tlsServer(t, xrayTLS(t, ca, "*.lbl1.zone-a.test"))
	r := &runner{env: env(ca, netip.AddrPort{}), timeout: timeoutForTest}
	c := r.hello(context.Background(), node, "x.other.zone-a.test", false)
	if c.Result != ResultTLSError || c.Detail != "alert_112" {
		t.Fatalf("unknown name: %+v", c)
	}
	if b := *c.Bytes; b == 0 || b > 64 {
		t.Fatalf("an alert is a few bytes, got %d", b)
	}
	if c := r.hello(context.Background(), node, "x.lbl1.zone-a.test", false); c.Result != ResultOK {
		t.Fatalf("name under the label: %+v", c)
	}
	// Нода без rejectUnknownSni (sing-box, донор) отдаёт свой сертификат: ошибка проверки у клиента — тоже ответ.
	plain := tlsServer(t, plainTLS(t, ca, "donor.test"))
	if c := r.hello(context.Background(), plain, "x.other.zone-a.test", false); c.Result != ResultTLSError || c.Detail != "cert" {
		t.Fatalf("server without rejectUnknownSni: %+v", c)
	}
}

const timeoutForTest = 700_000_000 // 700 мс

// Reality и ShadowTLS: имя донора на наш IP режут — «одно имя»; режут всё TLS на наш адрес — «IP или порт».
func TestDonorVerdicts(t *testing.T) {
	ca := newCA(t)
	donor := tlsServer(t, plainTLS(t, ca, "donor.test"))
	neutralSrv := tlsServer(t, plainTLS(t, ca, "neutral.test"))
	cases := []struct {
		name, want, results string
		rule                func(string) action
	}{
		{name: "donor name cut", rule: func(sni string) action {
			if sni == "donor.test" {
				return rst
			}
			return pass
		}, want: VerdictOneName, results: "ok,reset,skipped,reset,tls_error,skipped"},
		{name: "all TLS to the address cut", rule: func(string) action { return rst }, want: VerdictIPPort,
			results: "ok,reset,skipped,reset,reset,skipped"},
		{name: "nothing cut", want: VerdictUndetermined, results: "ok,ok,skipped,tls_error,tls_error,skipped"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &dpi{rule: c.rule}
			nd := (&dpi{rule: func(sni string) action {
				if c.rule != nil && sni == "donor.test" {
					return rst
				}
				return pass
			}}).front(t, neutralSrv)
			rep, err := Run(context.Background(), Target{Class: ClassDonorTLS, Server: d.front(t, donor), ServerName: "donor.test"},
				testOptions(nd), env(ca, netip.AddrPort{}))
			if err != nil {
				t.Fatal(err)
			}
			if rep.Verdict != c.want || results(rep) != c.results {
				t.Fatalf("got %s (%s), want %s (%s)", rep.Verdict, results(rep), c.want, c.results)
			}
			if rep.Checks[5].Detail != "no_transfer" {
				t.Fatalf("check 6 without a tunnel: %+v", rep.Checks[5])
			}
		})
	}
}

// Вход без имени (Shadowsocks): только 1 и 6; AmneziaWG — и 1 пропуск (UDP без ответа).
func TestPlain(t *testing.T) {
	ca := newCA(t)
	body := bigBody(t, ca, 256<<10)
	rep, err := Run(context.Background(), Target{Class: ClassPlain, Server: closedPort(t)}, testOptions(body), env(ca, body))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != VerdictIPPort || results(rep) != "reset,skipped,skipped,skipped,skipped,ok" {
		t.Fatalf("closed port: %s", rep)
	}
	frozen := (&dpi{freezeAfter: 16 << 10}).front(t, body)
	rep, err = Run(context.Background(), Target{Class: ClassPlain, Server: body, UDP: true}, testOptions(body), env(ca, frozen))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != VerdictThrottling || results(rep) != "skipped,skipped,skipped,skipped,skipped,frozen" {
		t.Fatalf("udp, frozen: %s", rep)
	}
	// Первые килобайты прошли (рукопожатие, заголовки ответа), тело встало: TLS-запись тела — до 16 КиБ, поэтому
	// расшифрованных байт тела может и не быть.
	if b := *rep.Checks[5].Bytes; b >= 256<<10 {
		t.Fatalf("frozen after the first kilobytes, bytes %d", b)
	}
}

// Hysteria2 с Salamander: обычное рукопожатие QUIC нода оставила бы без ответа — проверки 1–5 пропускаются с причиной
// obfuscated_udp (а не «IP или порт заблокированы»), вывод — по передаче через туннель.
func TestObfuscatedQUIC(t *testing.T) {
	ca := newCA(t)
	body := bigBody(t, ca, 256<<10)
	rep, err := Run(context.Background(), Target{Class: ClassPanelTLS, Server: closedPort(t), QUIC: true, Obfuscated: true,
		ServerName: workName}, testOptions(body), env(ca, body))
	if err != nil {
		t.Fatal(err)
	}
	if results(rep) != "skipped,skipped,skipped,skipped,skipped,ok" || rep.Checks[0].Detail != "obfuscated_udp" {
		t.Fatalf("salamander: %s", rep)
	}
}

// Отказ protect — не итог проверки, а ошибка набора: без защиты сокет ушёл бы в TUN.
func TestProtectFailureStopsTheChecks(t *testing.T) {
	ca := newCA(t)
	e := env(ca, netip.AddrPort{})
	e.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) {
		return nil, coreerr.New(coreerr.ProtectFailed, "no")
	}
	_, err := Run(context.Background(), Target{Class: ClassPlain, Server: netip.MustParseAddrPort("127.0.0.1:1")},
		testOptions(netip.MustParseAddrPort("127.0.0.1:2")), e)
	if coreerr.Code(err) != coreerr.ProtectFailed {
		t.Fatalf("err %v", err)
	}
}

func TestOptionsValidate(t *testing.T) {
	ok := testOptions(netip.MustParseAddrPort("1.1.1.1:443"))
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(*Options){
		func(o *Options) { o.TimeoutMillis = 0 },
		func(o *Options) { o.NeutralAddress = "one.one.one.one:443" },
		func(o *Options) { o.NeutralName = "" },
		func(o *Options) { o.StallMillis = o.TransferTimeoutMillis },
		func(o *Options) { o.TransferBytes = 0 },
		func(o *Options) { o.TransferURL = "" },
	} {
		o := ok
		f(&o)
		if coreerr.Code(o.Validate()) != coreerr.TunnelOptionsInvalid {
			t.Fatalf("not refused: %+v", o)
		}
	}
}

func TestSplitPanelName(t *testing.T) {
	l, z, ok := SplitPanelName("Abc.lbl1.zone-a.test")
	if !ok || l != "lbl1" || z != "zone-a.test" {
		t.Fatal(l, z, ok)
	}
	for _, n := range []string{"de.example.net", "www.example.com", "", "a..b.c"} {
		if _, _, ok := SplitPanelName(n); ok {
			t.Fatalf("%q is not a panel name", n)
		}
	}
	if l := Label(); len(l) != 10 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
		t.Fatalf("label %q", l)
	}
}

// Decide на всех ветках, которых стенд не даёт естественно.
func TestDecideBranches(t *testing.T) {
	mk := func(rs ...string) []Check {
		var c []Check
		for i, r := range rs {
			c = append(c, Check{Check: i + 1, Result: r})
		}
		return c
	}
	cases := []struct {
		class, neutral, want string
		c                    []Check
	}{
		{ClassPanelTLS, NeutralNotNeeded, VerdictUndetermined, mk("ok", "tls_error", "ok", "tls_error", "ok", "ok")},
		{ClassPanelTLS, NeutralZonePasses, VerdictUndetermined, mk("ok", "reset", "reset", "reset", "skipped", "ok")},
		{ClassPanelTLS, NeutralUnreachable, VerdictUndetermined, mk("ok", "reset", "reset", "reset", "reset", "ok")},
		{ClassPanelTLS, NeutralNotNeeded, VerdictUndetermined, mk("ok", "reset", "tls_error", "ok", "ok", "ok")},
		// Без имени нет рукопожатия самой ноды: обрыв передачи — «не определено», а не «протокол узнан».
		{ClassPlain, NeutralNotNeeded, VerdictUndetermined, mk("ok", "skipped", "skipped", "skipped", "skipped", "reset")},
		{ClassPanelTLS, NeutralNotNeeded, VerdictUndetermined, mk("ok")},
		// Полевые наборы 11–12.11.2026 (Trojan, AnyTLS; ShadowTLS с обрывом и с ошибкой TLS в 4; TUIC по QUIC).
		{ClassPanelTLS, NeutralNotNeeded, VerdictProtocolReset, mk("ok", "ok", "ok", "tls_error", "skipped", "reset")},
		{ClassDonorTLS, NeutralNotNeeded, VerdictProtocolReset, mk("ok", "ok", "skipped", "reset", "tls_error", "reset")},
		{ClassDonorTLS, NeutralNotNeeded, VerdictProtocolReset, mk("ok", "ok", "skipped", "tls_error", "tls_error", "reset")},
		{ClassNamedTLS, NeutralNotNeeded, VerdictProtocolReset, mk("ok", "ok", "skipped", "tls_error", "ok", "reset")},
		// Передача не дошла по сроку — это не обрыв: «не определено»; передачи не было — тоже.
		{ClassPanelTLS, NeutralNotNeeded, VerdictUndetermined, mk("ok", "ok", "ok", "tls_error", "skipped", "timeout")},
		{ClassPanelTLS, NeutralNotNeeded, VerdictUndetermined, mk("ok", "ok", "ok", "tls_error", "skipped", "skipped")},
		// Рабочее имя режут — вывод по имени, а не по передаче.
		{ClassPanelTLS, NeutralNotNeeded, VerdictOneName, mk("ok", "reset", "ok", "tls_error", "skipped", "reset")},
	}
	for i, c := range cases {
		if got := Decide(c.class, c.c, c.neutral); got != c.want {
			t.Fatalf("case %d: %s, want %s", i, got, c.want)
		}
	}
}

func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddrPort(ln.Addr().String())
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return a
}
