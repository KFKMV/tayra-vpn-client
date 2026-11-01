package blockcheck

// Локальный стенд проверок (без сети): центр сертификации теста, «нода» — TLS-сервер с конфигом TLS самого Xray-core
// (rejectUnknownSni, как у входов от панели, VPN-system internal/nodeagent/managed_inbounds.go), «донор» — TLS-сервер
// без отказа по имени (так отвечает сайт-донор через Reality и ShadowTLS), нейтральный адрес и ложный DPI: прокси
// перед сервером, который читает ClientHello и по имени пропускает, обрывает (RST) или молчит (тайм-аут), а после
// рукопожатия может «заморозить» передачу после первых килобайт.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool}
}

// issue — сертификат на names (PEM цепочки и ключа).
func (ca *testCA) issue(t *testing.T, names ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

// xrayTLS — серверный конфиг TLS, собранный кодом Xray-core той же версии, что у нод (docs/02-engines.md), с
// rejectUnknownSni, как у входов от панели.
func xrayTLS(t *testing.T, ca *testCA, wildcards ...string) *tls.Config {
	t.Helper()
	c := &xtls.Config{RejectUnknownSni: true}
	for _, w := range wildcards {
		cp, kp := ca.issue(t, w)
		c.Certificate = append(c.Certificate, &xtls.Certificate{Certificate: cp, Key: kp})
	}
	return c.GetTLSConfig()
}

// plainTLS — сервер без отказа по имени: на любое имя отдаёт свой сертификат (сайт-донор, нейтральный адрес).
func plainTLS(t *testing.T, ca *testCA, names ...string) *tls.Config {
	t.Helper()
	cp, kp := ca.issue(t, names...)
	pair, err := tls.X509KeyPair(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}}
}

// tlsServer — TLS-сервер на 127.0.0.1: завершает рукопожатие и держит соединение, пока клиент его не закроет.
func tlsServer(t *testing.T, conf *tls.Config) netip.AddrPort {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() }) //nolint:errcheck // стенд теста
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()                                   //nolint:errcheck // стенд теста
				if err := c.(*tls.Conn).Handshake(); err != nil { //nolint:forcetypeassert // tls.Listen
					return
				}
				io.Copy(io.Discard, c) //nolint:errcheck // стенд теста: ждём закрытия клиентом
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// action ложного DPI по имени в ClientHello.
type action int

const (
	pass action = iota
	rst         // обрыв: RST сразу после ClientHello
	drop        // молчание: ClientHello никуда не уходит, ответа нет (тайм-аут)
)

// dpi — прокси перед backend: решает по имени в ClientHello (rule) и после рукопожатия может заморозить поток от
// сервера к клиенту после freezeAfter байт (0 — не морозит).
type dpi struct {
	rule        func(sni string) action
	freezeAfter int64
	seen        sync.Map // имя → сколько раз видели (для проверки, что проверка была)
}

func (d *dpi) front(t *testing.T, backend netip.AddrPort) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns sync.WaitGroup
	t.Cleanup(func() { ln.Close() }) //nolint:errcheck // стенд теста
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() { defer conns.Done(); d.handle(c, backend) }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func (d *dpi) handle(c net.Conn, backend netip.AddrPort) {
	defer c.Close() //nolint:errcheck // стенд теста
	sni, hello, err := readHello(c)
	if err != nil {
		return
	}
	n, _ := d.seen.LoadOrStore(sni, new(atomic.Int64))
	n.(*atomic.Int64).Add(1) //nolint:forcetypeassert // только *atomic.Int64
	act := pass
	if d.rule != nil {
		act = d.rule(sni)
	}
	switch act {
	case rst:
		c.(*net.TCPConn).SetLinger(0) //nolint:errcheck,forcetypeassert // стенд: закрытие с RST
		return
	case drop:
		c.SetReadDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck // стенд теста
		io.Copy(io.Discard, c)                              //nolint:errcheck // молчим, пока клиент не уйдёт
		return
	}
	b, err := net.Dial("tcp", backend.String())
	if err != nil {
		return
	}
	defer b.Close() //nolint:errcheck // стенд теста
	if _, err := b.Write(hello); err != nil {
		return
	}
	go io.Copy(b, c) //nolint:errcheck // стенд теста
	if d.freezeAfter > 0 {
		io.CopyN(c, b, d.freezeAfter)                       //nolint:errcheck // первые килобайты проходят
		c.SetReadDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck // стенд теста
		io.Copy(io.Discard, c)                              //nolint:errcheck // дальше — тишина, соединение открыто
		return
	}
	io.Copy(c, b) //nolint:errcheck // стенд теста
}

// readHello — ClientHello от клиента: имя (SNI) и прочитанные байты, чтобы переслать их дальше. Разбирает сам
// crypto/tls: сервер с GetConfigForClient видит ClientHelloInfo и обрывает рукопожатие, ответ никуда не уходит.
func readHello(c net.Conn) (string, []byte, error) {
	rec := &recorder{r: c}
	var sni string
	errStop := errors.New("hello read")
	srv := tls.Server(rec, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		sni = h.ServerName
		return nil, errStop
	}})
	err := srv.Handshake()
	if !errors.Is(err, errStop) {
		return "", nil, err
	}
	return sni, rec.buf, nil
}

type recorder struct {
	r   net.Conn
	buf []byte
}

func (r *recorder) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.buf = append(r.buf, b[:n]...)
	return n, err
}
func (r *recorder) Write(b []byte) (int, error)        { return len(b), nil } // ответ сервера-разборщика — в никуда
func (r *recorder) Close() error                       { return nil }
func (r *recorder) LocalAddr() net.Addr                { return r.r.LocalAddr() }
func (r *recorder) RemoteAddr() net.Addr               { return r.r.RemoteAddr() }
func (r *recorder) SetDeadline(t time.Time) error      { return r.r.SetDeadline(t) }
func (r *recorder) SetReadDeadline(t time.Time) error  { return r.r.SetReadDeadline(t) }
func (r *recorder) SetWriteDeadline(t time.Time) error { return r.r.SetWriteDeadline(t) }

// bigBody — HTTPS-сервер с телом size байт (адрес проверки 6).
func bigBody(t *testing.T, ca *testCA, size int) netip.AddrPort {
	t.Helper()
	conf := plainTLS(t, ca, "transfer.test")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, size)) //nolint:errcheck // стенд теста
	}), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)                  //nolint:errcheck // стенд теста
	t.Cleanup(func() { srv.Close() }) //nolint:errcheck // стенд теста
	return netip.MustParseAddrPort(ln.Addr().String())
}

// env — окружение проверок стенда: прямые сокеты, корни теста, передача — HTTPS через addr (в тестах «замедления»
// — через DPI) с именем transfer.test.
func env(ca *testCA, transferVia netip.AddrPort) Env {
	labels := atomic.Int64{}
	return Env{
		DialTCP: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", a.String())
		},
		ListenUDP: func(ctx context.Context, _ netip.AddrPort) (net.PacketConn, error) {
			var lc net.ListenConfig
			return lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
		},
		Transfer: func(ctx context.Context, url string) (*http.Response, error) {
			if !transferVia.IsValid() {
				return nil, ErrNoTransfer
			}
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.pool, ServerName: "transfer.test"},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", transferVia.String())
				}}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return nil, err
			}
			return tr.RoundTrip(req)
		},
		RootCAs: ca.pool,
		Label: func() string {
			return "r" + strings.Repeat("x", 3) + string(rune('a'+labels.Add(1)%26))
		},
	}
}

func testOptions(neutral netip.AddrPort) Options {
	return Options{TimeoutMillis: 700, NeutralAddress: neutral.String(), NeutralName: "neutral.test",
		TransferURL: "https://transfer.test/down", TransferBytes: 256 << 10, StallMillis: 400, TransferTimeoutMillis: 3000}
}
