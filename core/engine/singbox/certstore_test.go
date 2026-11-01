package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/certificate"
	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Имя входа в сертификатах теста (как server_name ленты).
const testNodeName = "node.tayra.test"

// testCA — свой корень теста: так выглядел бы корень, который пользователь установил на телефон (ISCA/«Qaznet
// Trust»), или корень MITM-прокси.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// leaf — сертификат сервера на testNodeName от этого корня.
func (ca testCA) leaf(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: testNodeName},
		DNSNames: []string{testNodeName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsServer — TLS-сервер на 127.0.0.1 с сертификатом cert (как вход ноды или MITM-прокси на пути); адрес — в ответе.
func tlsServer(t *testing.T, cert tls.Certificate) netip.AddrPort {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // слушатель закрыт в конце теста
			}
			go func() {
				// Рукопожатие сервера: отказ клиента здесь ожидаем — его результат проверяет клиент.
				_ = c.(*tls.Conn).Handshake() //nolint:errcheck // результат рукопожатия проверяет клиентская сторона
				_ = c.Close()                 //nolint:errcheck // соединение теста, после рукопожатия не нужно
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// tlsEndpoints — входы ленты с TLS, которые обслуживает sing-box: Trojan (uTLS), TUIC и AnyTLS (TLS Go), на имени
// testNodeName; certificate — свой сертификат ноды (certificate ленты), "" — нет.
func tlsEndpoints(certificate string) []nativev1.Endpoint {
	conn := func(id, protocol string, alpn []string) nativev1.Connection {
		return nativev1.Connection{ID: id, Protocol: protocol, Port: 443, Host: testNodeName, Network: "raw",
			Security: "tls", ServerName: testNodeName, ALPN: alpn, Certificate: certificate}
	}
	return []nativev1.Endpoint{
		{Engine: nativev1.EngineXray, Profile: nativev1.ProfileTrojan, Credential: "p", Endpoint: conn("trojan", "trojan", nil)},
		{Engine: nativev1.EngineSingBox, Profile: nativev1.ProfileTUIC, DeviceUUID: "11111111-2222-3333-4444-555555555555",
			Credential: "p", Endpoint: conn("tuic", "tuic", []string{"h3"})},
		{Engine: nativev1.EngineSingBox, Profile: nativev1.ProfileAnyTLS, Credential: "p", Endpoint: conn("anytls", "anytls", nil)},
	}
}

// parsedConfig — конфиг Config для входов es (адрес server), разобранный так же, как в Start (registries, sjson).
func parsedConfig(t *testing.T, es []nativev1.Endpoint, server netip.AddrPort) (context.Context, option.Options) {
	t.Helper()
	spec := Spec{MTU: 1500, Inet4: netip.MustParsePrefix("172.19.0.1/30"), Inet6: netip.MustParsePrefix("fdfe:dcba:9876::1/126"),
		DNS:     DNSServer{Type: "https", Addr: netip.MustParseAddrPort("1.1.1.1:443"), Path: "/dns-query"},
		Routing: nativev1.Routing{Final: "vpn"}, CacheDir: t.TempDir(), LogLevel: "warn"}
	for i, e := range es {
		spec.Entries = append(spec.Entries, Entry{Tag: EntryTag(i), Outbound: configOutbound{e: e, server: server}})
	}
	spec.Selected = EntryTag(0)
	cfg, err := Config(spec)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := registries(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, opts
}

// withStore — контекст с хранилищем корней из options, как его регистрирует box.New.
func withStore(t *testing.T, ctx context.Context, options option.CertificateOptions) (context.Context, adapter.CertificateStore) {
	t.Helper()
	store, err := certificate.NewStore(ctx, log.NewNOPFactory().Logger(), options)
	if err != nil {
		t.Fatal(err)
	}
	ctx = service.ContextWithDefaultRegistry(ctx)
	service.MustRegister[adapter.CertificateStore](ctx, store)
	return ctx, store
}

// handshakes — рукопожатие TLS каждого выхода входов (тег ep-N) с server: ошибка по тегу, nil — принято.
func handshakes(t *testing.T, ctx context.Context, opts option.Options, server netip.AddrPort) map[string]error {
	t.Helper()
	got := map[string]error{}
	for _, o := range opts.Outbounds {
		if !strings.HasPrefix(o.Tag, "ep-") {
			continue
		}
		w, ok := o.Options.(option.OutboundTLSOptionsWrapper)
		if !ok || w.TakeOutboundTLSOptions() == nil || !w.TakeOutboundTLSOptions().Enabled {
			t.Fatalf("outbound %s (%s) has no tls", o.Tag, o.Type)
		}
		cfg, err := sbtls.NewClient(ctx, log.NewNOPFactory().Logger(), server.Addr().String(), *w.TakeOutboundTLSOptions())
		if err != nil {
			t.Fatalf("%s: tls client: %v", o.Tag, err)
		}
		conn, err := net.DialTimeout("tcp", server.String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		tc, err := sbtls.ClientHandshake(hctx, conn, cfg)
		cancel()
		got[o.Tag+"/"+o.Type] = err
		if err == nil {
			err = tc.Close()
		} else {
			err = conn.Close()
		}
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Logf("%s: close: %v", o.Tag, err)
		}
	}
	if len(got) != 3 {
		t.Fatalf("handshakes of %d outbounds, want 3 (trojan, tuic, anytls): %v", len(got), got)
	}
	return got
}

// TestConfigCertificateStore — конфиг sing-box всегда задаёт хранилище корней явно (CertificateStore), а не
// умолчание sing-box: на Android это AndroidCAStore с пользовательскими корнями.
func TestConfigCertificateStore(t *testing.T) {
	_, opts := parsedConfig(t, tlsEndpoints(""), netip.MustParseAddrPort("192.0.2.1:443"))
	if CertificateStore != "chrome" {
		t.Fatalf("CertificateStore = %q: the choice is documented in docs/03 and docs/07, change them together", CertificateStore)
	}
	if opts.Certificate == nil || opts.Certificate.Store != CertificateStore ||
		len(opts.Certificate.Certificate)+len(opts.Certificate.CertificatePath)+len(opts.Certificate.CertificateDirectoryPath) != 0 {
		t.Fatalf("certificate block %+v, want only store %q", opts.Certificate, CertificateStore)
	}
}

// TestForeignRootRejected — главный случай (подмена на пути корнем, который пользователь установил на телефон):
// входы Trojan, TUIC и AnyTLS на сертификате от такого корня sing-box отклоняет с хранилищем CertificateStore, хотя с
// хранилищем, где этот корень есть (так на Android выглядит store "system" — AndroidCAStore с корнем пользователя),
// принимает. Свой сертификат ноды из ленты (certificate) — принимается: он закреплён для своего входа.
func TestForeignRootRejected(t *testing.T) {
	mitm := newTestCA(t, "Test User-Installed Root (MITM)")
	server := tlsServer(t, mitm.leaf(t))

	ctx, opts := parsedConfig(t, tlsEndpoints(""), server)
	sctx, _ := withStore(t, ctx, *opts.Certificate)
	for tag, err := range handshakes(t, sctx, opts, server) {
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Errorf("%s: store %q: got %v, want x509.UnknownAuthorityError (the foreign root must be rejected)", tag, CertificateStore, err)
		}
	}

	// Контроль: хранилище с этим корнем (как AndroidCAStore с корнем пользователя) — подмена прошла бы.
	ctx, opts = parsedConfig(t, tlsEndpoints(""), server)
	uctx, _ := withStore(t, ctx, option.CertificateOptions{Store: "none", Certificate: []string{mitm.pem}})
	for tag, err := range handshakes(t, uctx, opts, server) {
		if err != nil {
			t.Errorf("%s: store with the user root: %v (control: the test server must be reachable)", tag, err)
		}
	}

	// Свой сертификат ноды в ленте — принимается и при CertificateStore.
	ctx, opts = parsedConfig(t, tlsEndpoints(mitm.pem), server)
	pctx, _ := withStore(t, ctx, *opts.Certificate)
	for tag, err := range handshakes(t, pctx, opts, server) {
		if err != nil {
			t.Errorf("%s: pinned feed certificate: %v", tag, err)
		}
	}

	// Другой корень при закреплённом сертификате ноды — отказ: закрепление не открывает доступ остальным корням.
	other := newTestCA(t, "Other Root")
	ctx, opts = parsedConfig(t, tlsEndpoints(other.pem), server)
	octx, _ := withStore(t, ctx, *opts.Certificate)
	for tag, err := range handshakes(t, octx, opts, server) {
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Errorf("%s: pinned other root: got %v, want x509.UnknownAuthorityError", tag, err)
		}
	}
}

// TestCertificateStoreHasLetsEncrypt — во встроенном хранилище есть ISRG Root X1 и X2: входы от панели — на
// сертификатах Let's Encrypt (VPN-system docs/02), без этих корней не подключился бы ни один TLS-вход.
func TestCertificateStoreHasLetsEncrypt(t *testing.T) {
	ctx, opts := parsedConfig(t, tlsEndpoints(""), netip.MustParseAddrPort("192.0.2.1:443"))
	_, store := withStore(t, ctx, *opts.Certificate)
	raw, err := os.ReadFile("testdata/isrg-roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: store.Pool()}); err != nil {
			t.Errorf("%s is not in store %q: %v", c.Subject.CommonName, CertificateStore, err)
		}
		n++
	}
	if n != 2 {
		t.Fatalf("testdata/isrg-roots.pem: %d certificates, want ISRG Root X1 and X2", n)
	}
}

// TestCheckCertificateStore — Start отказывает (engine_start_failed), если sing-box проверяет TLS не хранилищем
// CertificateStore: нет хранилища или оно другое, в том числе "system" (корни телефона с пользовательскими).
func TestCheckCertificateStore(t *testing.T) {
	ctx, opts := parsedConfig(t, tlsEndpoints(""), netip.MustParseAddrPort("192.0.2.1:443"))
	if err := checkCertificateStore(ctx); coreerr.Code(err) != coreerr.EngineStartFailed {
		t.Fatalf("no store: %v, want %s", err, coreerr.EngineStartFailed)
	}
	sctx, _ := withStore(t, ctx, *opts.Certificate)
	if err := checkCertificateStore(sctx); err != nil {
		t.Fatalf("store %q: %v", CertificateStore, err)
	}
	for _, kind := range []string{"system", "mozilla", "none"} {
		ctx, _ := parsedConfig(t, tlsEndpoints(""), netip.MustParseAddrPort("192.0.2.1:443"))
		kctx, _ := withStore(t, ctx, option.CertificateOptions{Store: kind})
		if err := checkCertificateStore(kctx); coreerr.Code(err) != coreerr.EngineStartFailed {
			t.Errorf("store %q: %v, want %s", kind, err, coreerr.EngineStartFailed)
		}
	}
}
