//go:build linux || windows

package tunnel

// Лаборатория живых тестов туннеля — общая для Linux (live_test.go: пространство имён, TUN по дескриптору, как на Android)
// и Windows (live_windows_test.go: Wintun, который создаёт sing-box): серверы тех же модулей, что у клиента (Xray-core,
// sing-box, amneziawg-go) на labAddr (127.0.0.1; у теста системы Windows — адрес раннера), цель HTTP «за нодой», резолвер туннеля, лента лаборатории.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	mdns "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	sbservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/tuic"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/xtls/xray-core/core"
	"golang.org/x/crypto/curve25519"

	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/router"
	xserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"

	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// directHostIP6 — AAAA сайтов теста: адрес, до которого мимо VPN не дойти (у сети под туннелем IPv6 нет).
const directHostIP6 = "2001:db8::20"

// labAddr — адрес серверов лаборатории: 127.0.0.1 (Linux и TestLiveWindows). Тест системы на Windows ставит адрес
// физического интерфейса раннера (StartSystemLab): сокеты движков там привязываются к нему (winnet.NewProtector, как у
// службы), и до 127.0.0.1 с такой привязкой не дойти.
var labAddr = "127.0.0.1"

const (
	labHost    = "lab.test"
	labTarget  = "198.18.0.10"
	labMark    = 0x7a
	targetPort = 20090
	donorPort  = 20091
	dnsPort    = 20053
	directPort = 20095
	// directIP — сеть правила ip_cidr → direct; directHostIP — адрес, куда ведёт сайт правила domain_suffix → direct
	// (внутри 198.18.0.0/15, который иначе идёт через VPN).
	directIP     = "198.19.0.1"
	directHostIP = "198.18.0.20"
	directHost   = "direct.lab"
	// vpnHost — сайт правила domain_suffix → vpn, otherHost — сайт без правила (final), TestLiveProfilesDirectSites.
	vpnHost   = "vpn.lab"
	otherHost = "other.lab"
	// directTLSPort, directQUICPort — HTTPS и HTTP/3 на directHostIP (в диапазоне 20000-20099: ответы — в обход TUN).
	directTLSPort  = 20096
	directQUICPort = 20097
	labDNS         = "198.18.0.53"
	// labDoHIP и dohPort — DoH туннеля «как в ленте службы Windows» (winsvc.DefaultTunnelDNS, https://1.1.1.1/dns-query):
	// серверы нод ведут TCP на порт 443 в DoH лаборатории на labAddr:dohPort (startDoH), сертификат лаборатории — и
	// на этот IP (newKeys).
	labDoHIP  = "1.1.1.1"
	dohPort   = 20054
	labName   = "probe.lab."
	downBytes = 10 << 20
	upBytes   = 1 << 20
)

// Порты серверов профилей (к ним пускает только метка protect).
var labPorts = map[string]int{"vless_reality": 20001, "vless_xhttp": 20002, "trojan": 20003, "hysteria2": 20004,
	"ss_shadowtls": 20005, "tuic": 20006, "anytls": 20007, "amneziawg": 20008,
	"trojan_raw": 20009, "trojan_grpc": 20010, "trojan_httpupgrade": 20011, "trojan_xhttp": 20012, "hysteria2_salamander": 20013}

// Смена портов Hysteria2 в тесте: клиент шлёт на 20040–20049, nftables пространства имён перенаправляет их на вход
// hysteria2_salamander (на ноде то же делает агент, VPN-system internal/nodeagent/managed_hop.go — там prerouting, здесь
// output: клиент и сервер в одном пространстве) и запоминает порты, на которые шли пакеты (набор hy2_seen). Порты
// labHopExcept — как порты других служб ноды (TUIC и т. п.) внутри диапазона: их правило не перенаправляет (на ноде —
// набор hop_except), лента выдаёт их в hop.except, и клиент на них слать не должен. Их больше половины диапазона:
// клиент, который исключений не учёл бы, почти наверняка попал бы на них за несколько смен.
var labHopExcept = []int{20042, 20043, 20044, 20045, 20046, 20047}

const (
	labHopFrom, labHopTo = 20040, 20049
	labHopInterval       = 5 // с, наименьший у Xray
	labSalamander        = "lab-salamander-password"
)

// firstWriteBytes — тело первой записи: больше 8 КБ буфера Trojan-клиента Xray 26.3.27 (XTLS/Xray-core#5287).
const firstWriteBytes = 64 << 10

type labKeys struct {
	uuid                 string
	certPEM, keyPEM      string
	realityPriv, realPub string
	ssServer, ssUser     string
	stlsPassword         string
	awgServerPriv        string
	awgServerPub         string
	awgClientPriv        string
	awgClientPub         string
}

func randBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func x25519(t *testing.T) (priv, pub []byte) {
	priv = randBytes(t, 32)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func newKeys(t *testing.T) labKeys {
	k := labKeys{}
	u := randBytes(t, 16)
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	h := hex.EncodeToString(u)
	k.uuid = h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: labHost},
		DNSNames:    []string{labHost, "www.example.com", "www.example.org", directHost, vpnHost, otherHost},
		IPAddresses: []net.IP{net.ParseIP(labDoHIP)}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	k.certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	k.keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
	rp, rpub := x25519(t)
	k.realityPriv, k.realPub = base64.RawURLEncoding.EncodeToString(rp), base64.RawURLEncoding.EncodeToString(rpub)
	k.ssServer, k.ssUser = base64.StdEncoding.EncodeToString(randBytes(t, 16)), base64.StdEncoding.EncodeToString(randBytes(t, 16))
	k.stlsPassword = hex.EncodeToString(randBytes(t, 8))
	sp, spub := x25519(t)
	cp, cpub := x25519(t)
	k.awgServerPriv, k.awgServerPub = hex.EncodeToString(sp), base64.StdEncoding.EncodeToString(spub)
	k.awgClientPriv, k.awgClientPub = base64.StdEncoding.EncodeToString(cp), hex.EncodeToString(cpub)
	return k
}

// target — HTTP-цель: /down?n= — n байт узора, /up — сколько байт узора пришло, /generate_204 — 204.
func target() http.Handler {
	mux := http.NewServeMux()
	// /where — «через VPN»: сюда серверы нод ведут всё, что пришло через вход (TestLiveProfilesDirectSites).
	mux.HandleFunc("/where", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "vpn") })
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		bw := bufio.NewWriterSize(w, 64<<10)
		for i := 0; i < n; i++ {
			if err := bw.WriteByte(byte(i % 251)); err != nil {
				return
			}
		}
		bw.Flush() //nolint:errcheck // клиент сам проверит длину и узор
	})
	mux.HandleFunc("/up", func(w http.ResponseWriter, r *http.Request) {
		br := bufio.NewReader(r.Body)
		n := 0
		for {
			c, err := br.ReadByte()
			if err == io.EOF {
				break
			}
			if err != nil || c != byte(n%251) {
				http.Error(w, fmt.Sprintf("bad body at %d: %v", n, err), http.StatusBadRequest)
				return
			}
			n++
		}
		fmt.Fprint(w, n)
	})
	return mux
}

func serve(t *testing.T, l net.Listener, h http.Handler) {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go s.Serve(l) //nolint:errcheck // Serve кончается закрытием в t.Cleanup
	t.Cleanup(func() { s.Close() })
}

func startXrayServer(t *testing.T, k labKeys) {
	certs := []any{map[string]any{"certificate": strings.Split(strings.TrimSpace(k.certPEM), "\n"),
		"key": strings.Split(strings.TrimSpace(k.keyPEM), "\n")}}
	tlsS := func(alpn ...string) map[string]any {
		m := map[string]any{"certificates": certs}
		if len(alpn) > 0 {
			m["alpn"] = alpn
		}
		return m
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": cmpOr(os.Getenv("TAYRA_LIVE_XRAY_LOG"), "warning")},
		"inbounds": []any{
			map[string]any{"listen": labAddr, "port": labPorts["vless_reality"], "protocol": "vless",
				"settings": map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": k.uuid, "flow": "xtls-rprx-vision"}}},
				"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
					"target": fmt.Sprintf("%s:%d", labAddr, donorPort), "serverNames": []string{"www.example.com"},
					"privateKey": k.realityPriv, "shortIds": []string{"ab12"}}}},
			map[string]any{"listen": labAddr, "port": labPorts["vless_xhttp"], "protocol": "vless",
				"settings":       map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": k.uuid}}},
				"streamSettings": map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": tlsS(), "xhttpSettings": map[string]any{"path": "/x", "mode": "auto"}}},
			map[string]any{"listen": labAddr, "port": labPorts["trojan"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "ws", "security": "tls", "tlsSettings": tlsS(), "wsSettings": map[string]any{"path": "/t"}}},
			// Trojan на остальных транспортах панели: raw, gRPC, HTTPUpgrade — клиент sing-box (TrojanTakeover), XHTTP —
			// клиент Xray (в sing-box XHTTP нет).
			map[string]any{"listen": labAddr, "port": labPorts["trojan_raw"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "raw", "security": "tls", "tlsSettings": tlsS()}},
			map[string]any{"listen": labAddr, "port": labPorts["trojan_grpc"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "grpc", "security": "tls", "tlsSettings": tlsS(), "grpcSettings": map[string]any{"serviceName": "tg"}}},
			map[string]any{"listen": labAddr, "port": labPorts["trojan_httpupgrade"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "httpupgrade", "security": "tls", "tlsSettings": tlsS(), "httpupgradeSettings": map[string]any{"path": "/hu"}}},
			map[string]any{"listen": labAddr, "port": labPorts["trojan_xhttp"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": tlsS(), "xhttpSettings": map[string]any{"path": "/tx", "mode": "auto"}}},
			map[string]any{"listen": labAddr, "port": labPorts["hysteria2"], "protocol": "hysteria",
				"settings": map[string]any{"version": 2, "clients": []any{map[string]any{"auth": k.uuid}}},
				"streamSettings": map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tlsS("h3"),
					"hysteriaSettings": map[string]any{"version": 2}}},
			// Hysteria2 с Salamander — как вход от панели (VPN-system internal/nodeagent/managed_inbounds.go).
			map[string]any{"listen": labAddr, "port": labPorts["hysteria2_salamander"], "protocol": "hysteria",
				"settings": map[string]any{"version": 2, "clients": []any{map[string]any{"auth": k.uuid}}},
				"streamSettings": map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tlsS("h3"),
					"hysteriaSettings": map[string]any{"version": 2},
					"finalmask": map[string]any{"udp": []any{map[string]any{"type": "salamander",
						"settings": map[string]any{"password": labSalamander}}}}}},
		},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", labAddr, targetPort)}},
			map[string]any{"tag": "dns-out", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", labAddr, dnsPort)}},
			map[string]any{"tag": "doh-out", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", labAddr, dohPort)}}},
		"routing": map[string]any{"rules": []any{map[string]any{"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"},
			map[string]any{"type": "field", "network": "tcp", "port": "443", "outboundTag": "doh-out"}}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := xserial.LoadJSONConfig(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
}

func startSingBoxServer(t *testing.T, k labKeys) {
	in := inbound.NewRegistry()
	shadowtls.RegisterInbound(in)
	shadowsocks.RegisterInbound(in)
	tuic.RegisterInbound(in)
	anytls.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dr := dns.NewTransportRegistry()
	local.RegisterTransport(dr)
	ctx = box.Context(ctx, in, out, endpoint.NewRegistry(), dr, sbservice.NewRegistry(), certificate.NewRegistry())
	tlsIn := map[string]any{"enabled": true, "certificate": k.certPEM, "key": k.keyPEM}
	cfg := map[string]any{
		"log": map[string]any{"level": cmpOr(os.Getenv("TAYRA_LIVE_SERVER_LOG"), "warn")},
		"inbounds": []any{
			map[string]any{"type": "shadowtls", "tag": "stls", "listen": labAddr, "listen_port": labPorts["ss_shadowtls"],
				"version": 3, "users": []any{map[string]any{"password": k.stlsPassword}}, "strict_mode": true,
				"handshake": map[string]any{"server": labAddr, "server_port": donorPort}, "detour": "ss"},
			map[string]any{"type": "shadowsocks", "tag": "ss", "method": "2022-blake3-aes-128-gcm", "password": k.ssServer,
				"users": []any{map[string]any{"name": "u", "password": k.ssUser}}},
			map[string]any{"type": "tuic", "tag": "tuic", "listen": labAddr, "listen_port": labPorts["tuic"],
				// Как вход sing-box ноды (VPN-system nodeagent, singBoxPanelConfig): имя пользователя — UUID устройства.
				"users": []any{map[string]any{"name": k.uuid, "uuid": k.uuid, "password": k.uuid}}, "congestion_control": "bbr",
				"tls": map[string]any{"enabled": true, "certificate": k.certPEM, "key": k.keyPEM, "alpn": []string{"h3"}}},
			map[string]any{"type": "anytls", "tag": "anytls", "listen": labAddr, "listen_port": labPorts["anytls"],
				"users": []any{map[string]any{"name": k.uuid, "password": k.uuid}}, "tls": tlsIn},
		},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{"rules": []any{
			map[string]any{"inbound": []string{"ss", "tuic", "anytls"}, "port": 53, "action": "route",
				"outbound": "direct", "override_address": labAddr, "override_port": dnsPort},
			map[string]any{"inbound": []string{"ss", "tuic", "anytls"}, "network": "tcp", "port": 443, "action": "route",
				"outbound": "direct", "override_address": labAddr, "override_port": dohPort},
			map[string]any{"inbound": []string{"ss", "tuic", "anytls"}, "action": "route",
				"outbound": "direct", "override_address": labAddr, "override_port": targetPort}}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
}

var awgParams = map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "15", "S2": "18", "S3": "20", "S4": "12",
	"H1": "123456", "H2": "234567", "H3": "345678", "H4": "456789", "I1": "<b 0xc0ffee><r 16>"}

func startAWGServer(t *testing.T, k labKeys) {
	// directIP и directHostIP — и за этой нодой: серверы других профилей ведут всё в target (redirect), у
	// amneziawg-go назначение — адрес пакета, поэтому «через VPN» к этим адресам отвечает netstack (TestLiveProfilesDirectSites).
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.168.3.1"), netip.MustParseAddr(labTarget),
		netip.MustParseAddr(labDNS), netip.MustParseAddr(directIP), netip.MustParseAddr(directHostIP)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf,
		Errorf: func(f string, a ...any) { t.Logf("awg server: "+f, a...) }})
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\n", k.awgServerPriv, labPorts["amneziawg"])
	for _, name := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1"} {
		fmt.Fprintf(&b, "%s=%s\n", strings.ToLower(name), awgParams[name])
	}
	fmt.Fprintf(&b, "public_key=%s\nallowed_ip=10.168.3.4/32\n", k.awgClientPub)
	if err := dev.IpcSet(b.String()); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	l, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(labTarget), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	serve(t, l, target())
	for _, ip := range []string{directIP, directHostIP} {
		dl, err := tnet.ListenTCP(&net.TCPAddr{IP: net.ParseIP(ip), Port: directPort})
		if err != nil {
			t.Fatal(err)
		}
		serve(t, dl, target())
	}
	pc, err := tnet.ListenUDP(&net.UDPAddr{IP: net.ParseIP(labDNS), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go serveDNS(pc, nil)
}

// serveDNS — DNS-сервер «той стороны»: probe.lab → labTarget; каждый запрос считается в n (он дошёл только через
// туннель: другого пути к этому серверу у клиента нет).
func serveDNS(pc net.PacketConn, n *atomic.Int64) {
	buf := make([]byte, 1500)
	for {
		size, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if out, ok := answerDNS(buf[:size], n); ok {
			pc.WriteTo(out, from) //nolint:errcheck // клиент повторит запрос
		}
	}
}

// answerDNS — ответ резолвера «той стороны» на запрос b (labNames, labNames6), запрос считается в n; false — запрос не
// разобран.
func answerDNS(b []byte, n *atomic.Int64) ([]byte, bool) {
	var q mdns.Msg
	if q.Unpack(b) != nil || len(q.Question) != 1 {
		return nil, false
	}
	if n != nil {
		n.Add(1)
	}
	r := new(mdns.Msg)
	r.SetReply(&q)
	if a, ok := labNames[q.Question[0].Name]; ok && q.Question[0].Qtype == mdns.TypeA {
		r.Answer = append(r.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A: net.ParseIP(a)})
	}
	if a, ok := labNames6[q.Question[0].Name]; ok && q.Question[0].Qtype == mdns.TypeAAAA {
		r.Answer = append(r.Answer, &mdns.AAAA{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
			AAAA: net.ParseIP(a)})
	}
	out, err := r.Pack()
	return out, err == nil
}

// startDoH — DoH «той стороны» (RFC 8484, POST и GET /dns-query) на labAddr:dohPort с сертификатом лаборатории: к нему
// серверы нод ведут TCP на порт 443 (DNS туннеля https://1.1.1.1/dns-query, как в ленте службы Windows). Запросы
// считаются в dnsQueries, как у UDP-резолвера.
func startDoH(t *testing.T, k labKeys) {
	cert, err := tls.X509KeyPair([]byte(k.certPEM), []byte(k.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", fmt.Sprintf("%s:%d", labAddr, dohPort), &tls.Config{Certificates: []tls.Certificate{cert},
		NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		var q []byte
		var err error
		if r.Method == http.MethodGet {
			q, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		} else {
			q, err = io.ReadAll(io.LimitReader(r.Body, 64<<10))
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, ok := answerDNS(q, &dnsQueries)
		if !ok {
			http.Error(w, "bad dns message", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out) //nolint:errcheck // клиент повторит запрос
	})
	serve(t, l, mux)
}

var dnsQueries atomic.Int64

// labNames — A-записи резолвера туннеля: probe.lab — цель за нодой, сайты TestLiveProfilesDirectSites — «прямой» адрес
// directHostIP (сайт «через VPN» тоже: куда он ушёл, видно по ответу, а не по адресу).
var labNames = map[string]string{labName: labTarget, directHost + ".": directHostIP, vpnHost + ".": directHostIP,
	otherHost + ".": directHostIP}

// labNames6 — AAAA-записи резолвера туннеля: у сайтов TestLiveProfilesDirectSites есть и IPv6 (мимо VPN недоступный).
var labNames6 = map[string]string{directHost + ".": directHostIP6, vpnHost + ".": directHostIP6, otherHost + ".": directHostIP6}

// resolveViaTunnel — имя через DNS, который служба отдаёт системе (адрес в TUN): запрос уходит в TUN, sing-box его
// перехватывает и разрешает резолвером туннеля.
func resolveViaTunnel(ctx context.Context) ([]string, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", net.JoinHostPort(TunDNS.String(), "53"))
	}}
	return r.LookupHost(ctx, strings.TrimSuffix(labName, "."))
}

func labFeed(k labKeys) nativev1.Config {
	tlsEp := func(id, proto string, port int, network string) nativev1.Connection {
		return nativev1.Connection{ID: id, Protocol: proto, Port: port, Host: labHost, Network: network, Security: "tls",
			ServerName: labHost, Certificate: k.certPEM}
	}
	ep := func(engineName, profile string, c nativev1.Connection, cred string) nativev1.Endpoint {
		return nativev1.Endpoint{DeviceUUID: k.uuid, Engine: engineName, Profile: profile, ProfileLabel: profile, Endpoint: c, Credential: cred}
	}
	reality := nativev1.Connection{ID: "vless-reality", Protocol: "vless", Port: labPorts["vless_reality"], Host: labHost,
		Network: "raw", Security: "reality", ServerName: "www.example.com", PublicKey: k.realPub, ShortID: "ab12", Flow: "xtls-rprx-vision"}
	xhttp := tlsEp("vless-xhttp", "vless", labPorts["vless_xhttp"], "xhttp")
	xhttp.Path, xhttp.Mode = "/x", "auto"
	trojan := tlsEp("trojan-ws", "trojan", labPorts["trojan"], "ws")
	trojan.Path = "/t"
	trojanRaw := tlsEp("trojan-raw", "trojan", labPorts["trojan_raw"], "raw")
	trojanGRPC := tlsEp("trojan-grpc", "trojan", labPorts["trojan_grpc"], "grpc")
	trojanGRPC.ServiceName = "tg"
	trojanHU := tlsEp("trojan-httpupgrade", "trojan", labPorts["trojan_httpupgrade"], "httpupgrade")
	trojanHU.Path = "/hu"
	trojanXHTTP := tlsEp("trojan-xhttp", "trojan", labPorts["trojan_xhttp"], "xhttp")
	trojanXHTTP.Path, trojanXHTTP.Mode = "/tx", "auto"
	hy2 := tlsEp("hysteria2", "hysteria2", labPorts["hysteria2"], "udp")
	hy2s := tlsEp("hysteria2-salamander", "hysteria2", labPorts["hysteria2_salamander"], "udp")
	hy2s.Obfs = &nativev1.Obfs{Type: nativev1.ObfsSalamander, Password: labSalamander}
	hy2s.Hop = &nativev1.PortHop{From: labHopFrom, To: labHopTo, Except: labHopExcept, Interval: labHopInterval}
	// ShadowTLS с UoT v2 из ленты (как объявляет агент ноды) и тот же вход без поля — нода UoT не объявила.
	stls := nativev1.Connection{ID: "shadowtls", Protocol: "shadowsocks", Port: labPorts["ss_shadowtls"], Host: labHost,
		SSMethod: "2022-blake3-aes-128-gcm", SSServerKey: k.ssServer, UDPOverTCP: nativev1.UDPOverTCPVersion,
		ShadowTLS: &nativev1.ShadowTLS{Version: 3, ServerName: "www.example.org", Password: k.stlsPassword}}
	stlsNoUoT := stls
	stlsNoUoT.ID, stlsNoUoT.UDPOverTCP = "shadowtls-no-uot", 0
	tuicC := tlsEp("tuic", "tuic", labPorts["tuic"], "udp")
	tuicC.ALPN = []string{"h3"}
	anyC := tlsEp("anytls", "anytls", labPorts["anytls"], "raw") // как выдаёт панель (subscription.ManagedEndpoint)
	awgC := nativev1.Connection{ID: "amneziawg", Protocol: "amneziawg", Port: labPorts["amneziawg"], Host: labHost,
		Network: "udp", PublicKey: k.awgServerPub, AWG: &nativev1.AWG{Version: "3.1", Parameters: awgParams}}
	awgEp := ep(nativev1.EngineAmneziaWG, nativev1.ProfileAmneziaWG, awgC, "")
	awgEp.Peer = &nativev1.WGPeer{Protocol: "amneziawg", Address: "10.168.3.4/32", TunnelNet: "10.168.3.0/24",
		Gateway: "10.168.3.1", DNS: []string{"10.168.3.1"}, AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1280, Keepalive: 25}
	return nativev1.Config{SchemaVersion: 1, Active: true, UpdateMinutes: 1, NodeSelection: "available",
		Settings: &nativev1.AppSettings{Protocol: "auto", Routing: nativev1.Routing{Mode: "all", Apps: nativev1.Apps{Mode: "all", List: []string{}},
			TunExclude: []string{"10.0.0.0/8", "192.168.0.0/16"}, Rules: []nativev1.RouteRule{
				{Outbound: "direct", DomainSuffix: []string{directHost}}, {Outbound: "direct", IPCIDR: []string{"198.19.0.0/24"}}},
			Final: "vpn"}},
		Requirements: nativev1.Requirements{KillSwitch: true, DNS: nativev1.DNSTunnel, IPv6: nativev1.IPv6BlockUnlessTunneled, CertificateVerification: true},
		PlaceOrder:   nativev1.PlaceOrder{Rule: "none"}, Choice: nativev1.Choice{Protocol: "auto"},
		Nodes: []nativev1.Node{
			// lab-1 выпускает по IPv6, lab-2 — нет: переход между ними перезапускает sing-box на том же TUN.
			{Name: "lab-1", Label: "lab-1", Country: "DE", ExitIPv6: true, Endpoints: []nativev1.Endpoint{
				ep(nativev1.EngineXray, nativev1.ProfileVLESSReality, reality, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileVLESSXHTTP, xhttp, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileTrojan, trojan, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileTrojan, trojanRaw, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileTrojan, trojanGRPC, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileTrojan, trojanHU, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileTrojan, trojanXHTTP, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileHysteria2, hy2, k.uuid),
				ep(nativev1.EngineXray, nativev1.ProfileHysteria2, hy2s, k.uuid)}},
			{Name: "lab-2", Label: "lab-2", Country: "FI", ExitIPv6: false, Endpoints: []nativev1.Endpoint{
				ep(nativev1.EngineSingBox, nativev1.ProfileSSShadowTLS, stls, k.ssServer+":"+k.ssUser),
				ep(nativev1.EngineSingBox, nativev1.ProfileSSShadowTLS, stlsNoUoT, k.ssServer+":"+k.ssUser),
				ep(nativev1.EngineSingBox, nativev1.ProfileTUIC, tuicC, k.uuid),
				ep(nativev1.EngineSingBox, nativev1.ProfileAnyTLS, anyC, k.uuid),
				awgEp}},
		}}
}

// firstWrite — HTTP-запрос с телом n байт одним вызовом Write сразу после подключения (через TUN маршрутом ядра):
// цель отвечает числом принятых байт узора.
func firstWrite(n int) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(labTarget, "80"), 15*time.Second)
	if err != nil {
		return err
	}
	defer c.Close() //nolint:errcheck // ответ уже прочитан или запись уже провалена
	if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	req := []byte(fmt.Sprintf("POST /up HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", labTarget, n))
	for i := 0; i < n; i++ {
		req = append(req, byte(i%251))
	}
	if _, err := c.Write(req); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close() //nolint:errcheck // тело прочитано
	if err != nil || string(got) != strconv.Itoa(n) {
		return fmt.Errorf("answer %d %q: %v", resp.StatusCode, got, err)
	}
	return nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// startLabCore — серверы лаборатории для Linux и Windows: цель HTTP за нодами, донор TLS, резолвер туннеля и серверы
// нод (Xray-core, sing-box, amneziawg-go).
func startLabCore(t *testing.T, k labKeys) {
	// Донор TLS (www.example.org для ShadowTLS v3) в тесте — со своим сертификатом (на ноде донор — настоящий сайт с
	// публичным корнем): системные CA этого процесса (Xray) — наш сертификат, а sing-box — см. TrustRootForTest ниже.
	caFile := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(caFile, []byte(k.certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	// sing-box системным CA не доверяет (только встроенный CertificateStore): его клиенту ShadowTLS наш сертификат
	// донора добавляется отдельно, только в тесте.
	t.Cleanup(singbox.TrustRootForTest(k.certPEM))
	tl, err := net.Listen("tcp", fmt.Sprintf("%s:%d", labAddr, targetPort))
	if err != nil {
		t.Fatal(err)
	}
	serve(t, tl, target())
	cert, err := tls.X509KeyPair([]byte(k.certPEM), []byte(k.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	dl, err := tls.Listen("tcp", fmt.Sprintf("%s:%d", labAddr, donorPort), &tls.Config{Certificates: []tls.Certificate{cert},
		NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	serve(t, dl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "donor") }))
	dpc, err := net.ListenPacket("udp", fmt.Sprintf("%s:%d", labAddr, dnsPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dpc.Close() })
	go serveDNS(dpc, &dnsQueries)
	startDoH(t, k)
	startXrayServer(t, k)
	startSingBoxServer(t, k)
	startAWGServer(t, k)
	time.Sleep(200 * time.Millisecond)
}
