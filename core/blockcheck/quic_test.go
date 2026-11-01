package blockcheck

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/quic-go"
)

// quicNode — QUIC-сервер с TLS-конфигом Xray (rejectUnknownSni), как вход Hysteria2 от панели: на ноде QUIC — у
// Xray свой (apernet/quic-go), но отказ по имени делает тот же crypto/tls (GetCertificate Xray), поэтому ответ —
// CONNECTION_CLOSE с CRYPTO_ERROR предупреждения TLS. Принимает рукопожатия и закрывает соединения.
func quicNode(t *testing.T, ca *testCA) netip.AddrPort {
	t.Helper()
	conf := xrayTLS(t, ca, "*.lbl1.zone-a.test", "*.lbl2.zone-b.test")
	conf.NextProtos = []string{"h3"}
	ln, err := quic.ListenAddr("127.0.0.1:0", conf, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() }) //nolint:errcheck // стенд теста
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			c.CloseWithError(0, "") //nolint:errcheck // стенд теста
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// blackhole — UDP-сокет, который читает и молчит (UDP режут или порт закрыт без ICMP).
func blackhole(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() }) //nolint:errcheck // стенд теста
	go func() {
		b := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(b); err != nil {
				return
			}
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func TestQUICUnknownNameIsACryptoError(t *testing.T) {
	ca := newCA(t)
	node := quicNode(t, ca)
	r := &runner{env: env(ca, netip.AddrPort{}), timeout: timeoutForTest}
	if c := r.hello(context.Background(), node, "x.other.zone-a.test", true); c.Result != ResultTLSError || c.Detail != "quic_crypto_112" {
		t.Fatalf("unknown name over QUIC: %+v", c)
	}
	if c := r.hello(context.Background(), node, "x.lbl1.zone-a.test", true); c.Result != ResultOK {
		t.Fatalf("name under the label over QUIC: %+v", c)
	}
	if c := r.hello(context.Background(), blackhole(t), "x.lbl1.zone-a.test", true); c.Result != ResultTimeout {
		t.Fatalf("UDP without an answer: %+v", c)
	}
}

// Hysteria2 от панели: ничего не режут — проверка 1 «UDP проходит» (отказ по контрольному имени — тоже ответ);
// UDP не проходит — «IP или порт».
func TestQUICPanel(t *testing.T) {
	ca := newCA(t)
	node := quicNode(t, ca)
	neutral := tlsServer(t, plainTLS(t, ca, "neutral.test"))
	tg := Target{Class: ClassPanelTLS, Server: node, QUIC: true, ServerName: workName, OtherZone: otherZone, ALPN: []string{"h3"}}
	rep, err := Run(context.Background(), tg, testOptions(neutral), env(ca, netip.AddrPort{}))
	if err != nil {
		t.Fatal(err)
	}
	if got := results(rep); got != "ok,ok,ok,tls_error,ok,skipped" || rep.Verdict != VerdictUndetermined {
		t.Fatalf("quic, nothing blocked: %s", rep)
	}
	tg.Server = blackhole(t)
	rep, err = Run(context.Background(), tg, testOptions(neutral), env(ca, netip.AddrPort{}))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checks[0].Result != ResultTimeout || rep.Verdict != VerdictIPPort {
		t.Fatalf("quic, UDP cut: %s", rep)
	}
}
