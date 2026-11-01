//go:build linux

// Живой тест — только Linux: сетевое пространство имён, TUN по дескриптору и метка сокета (SO_MARK).

package tunnel

// Живой тест туннеля (Ф0-3): в отдельном сетевом пространстве имён (unshare) — TUN, как его даёт
// VpnService.Builder.establish(), настоящий sing-box с TUN, и серверы тех же модулей, что у клиента (Xray-core,
// sing-box, amneziawg-go), на 127.0.0.1. Через каждый профиль — замер (Probe), 10 МБ вниз и 1 МБ вверх обычным
// HTTP-клиентом системы, трафик которого идёт в TUN маршрутом ядра, и первая запись 64 КБ одним вызовом сразу после
// подключения (ошибка Trojan-клиента Xray 26.3.27, docs/02-engines.md, «Известные ошибки движков»).
//
// protect() проверяется по-настоящему: правило маршрутизации пускает к портам серверов только сокеты с меткой
// 0x7a, а метку ставит тестовый Protector (на Android protect делает то же через свой fwmark). Сокет движка без
// protect ушёл бы в TUN по кругу, и передача не прошла бы.
//
// Порты на loopback: после всех передач список слушающих TCP-сокетов тот же, что до запуска туннеля (одни тестовые
// серверы) — у клиента нет локального SOCKS/HTTP-входа (риск Р4).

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
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	"golang.org/x/sys/unix"

	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/router"
	xserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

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
	labName        = "probe.lab."
	downBytes      = 10 << 20
	upBytes        = 1 << 20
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

func TestLiveProfiles(t *testing.T) {
	if os.Getenv("TAYRA_NETNS") != "1" {
		reexecInNetns(t)
		return
	}
	liveProfiles(t)
}

// reexecInNetns — тот же тест (t.Name()) в новом сетевом пространстве имён: unshare -rn (пользовательское), иначе sudo -n
// unshare -n (раннер CI). Ни то, ни другое недоступно — тест пропускается с причиной (это видно в выводе go test -v).
func reexecInNetns(t *testing.T) {
	if testing.Short() {
		t.Skip("live tunnel test is skipped in -short mode")
	}
	if !(singbox.Adapter{}).Info().Built {
		// Без тегов sing-box собран без gVisor, QUIC и uTLS: входы sing-box (TUIC, AnyTLS, ShadowTLS, Trojan) дали бы
		// engine_not_built посреди теста — причина видна сразу.
		t.Fatalf("live tunnel test needs the core build tags: go test -tags %s -ldflags=-checklinkname=0 (as in CI)", singbox.BuildTags)
	}
	var prefix []string
	for _, p := range [][]string{{"unshare", "-rn"}, {"sudo", "-n", "unshare", "-n"}} {
		if err := exec.Command(p[0], append(p[1:], "true")...).Run(); err == nil {
			prefix = p
			break
		}
	}
	if prefix == nil {
		const why = "live tunnel test needs a network namespace: neither 'unshare -rn' nor 'sudo -n unshare -n' works here"
		if os.Getenv("TAYRA_LIVE_REQUIRED") == "1" {
			t.Fatal(why) // CI: тест обязателен, пропуск был бы тихим
		}
		t.Skip(why)
	}
	args := append(prefix[1:], "env", "TAYRA_NETNS=1", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=8m")
	cmd := exec.Command(prefix[0], args...)
	out, err := cmd.CombinedOutput()
	t.Logf("netns run (%s):\n%s", strings.Join(prefix, " "), out)
	if err != nil {
		t.Fatalf("live tunnel test in netns failed: %v", err)
	}
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// openTun — TUN так же, как его отдаёт Android: открытый дескриптор готового интерфейса.
func openTun(t *testing.T) int {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/net/tun: %v", err)
	}
	ifr, err := unix.NewIfreq("tayra0")
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("TUNSETIFF: %v", err)
	}
	return fd
}

func setupNetns(t *testing.T) int {
	run(t, "ip", "link", "set", "lo", "up")
	fd := openTun(t)
	run(t, "ip", "addr", "add", TunInet4.String(), "dev", "tayra0")
	run(t, "ip", "link", "set", "tayra0", "up")
	// Таблица 100 — «всё в TUN», как маршруты VpnService. В локальную таблицу — только: сокеты с меткой protect,
	// ответы тестовых серверов (их порты источника), соединения серверов с целью, DNS и донором TLS, пакеты из TUN.
	run(t, "ip", "route", "add", "default", "dev", "tayra0", "table", "100")
	// Маршрут по умолчанию в main — только для sing-box тестового сервера (он ищет сеть по netlink; правило pref 100
	// ниже всё равно ведёт трафик в таблицу 100).
	run(t, "ip", "route", "add", "default", "dev", "lo")
	run(t, "ip", "rule", "add", "pref", "10", "fwmark", strconv.Itoa(labMark), "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "11", "sport", "20000-20099", "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "12", "dport", fmt.Sprintf("%d-%d", dnsPort, donorPort), "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "13", "iif", "tayra0", "lookup", "local")
	run(t, "ip", "rule", "add", "pref", "100", "lookup", "100")
	run(t, "ip", "rule", "del", "pref", "0")
	run(t, "ip", "rule", "add", "pref", "1000", "lookup", "local")
	return fd
}

// labPlatform — служба Android в тесте: protect ставит метку, DNS сети отвечает 127.0.0.1, журнал собирается.
type labPlatform struct {
	protects atomic.Int64
	mu       sync.Mutex
	logs     []string
}

func (p *labPlatform) Protect(fd uintptr) bool {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, labMark); err != nil {
		return false
	}
	p.protects.Add(1)
	return true
}

func (p *labPlatform) Log(level, message string) {
	p.mu.Lock()
	p.logs = append(p.logs, level+" "+message)
	p.mu.Unlock()
}

func (p *labPlatform) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	if host != labHost {
		return nil, fmt.Errorf("unknown host")
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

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
		DNSNames: []string{labHost, "www.example.com", "www.example.org", directHost, vpnHost, otherHost}, NotBefore: time.Now().Add(-time.Hour),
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
			map[string]any{"listen": "127.0.0.1", "port": labPorts["vless_reality"], "protocol": "vless",
				"settings": map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": k.uuid, "flow": "xtls-rprx-vision"}}},
				"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
					"target": fmt.Sprintf("127.0.0.1:%d", donorPort), "serverNames": []string{"www.example.com"},
					"privateKey": k.realityPriv, "shortIds": []string{"ab12"}}}},
			map[string]any{"listen": "127.0.0.1", "port": labPorts["vless_xhttp"], "protocol": "vless",
				"settings":       map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": k.uuid}}},
				"streamSettings": map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": tlsS(), "xhttpSettings": map[string]any{"path": "/x", "mode": "auto"}}},
			map[string]any{"listen": "127.0.0.1", "port": labPorts["trojan"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "ws", "security": "tls", "tlsSettings": tlsS(), "wsSettings": map[string]any{"path": "/t"}}},
			// Trojan на остальных транспортах панели: raw, gRPC, HTTPUpgrade — клиент sing-box (TrojanTakeover), XHTTP —
			// клиент Xray (в sing-box XHTTP нет).
			map[string]any{"listen": "127.0.0.1", "port": labPorts["trojan_raw"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "raw", "security": "tls", "tlsSettings": tlsS()}},
			map[string]any{"listen": "127.0.0.1", "port": labPorts["trojan_grpc"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "grpc", "security": "tls", "tlsSettings": tlsS(), "grpcSettings": map[string]any{"serviceName": "tg"}}},
			map[string]any{"listen": "127.0.0.1", "port": labPorts["trojan_httpupgrade"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "httpupgrade", "security": "tls", "tlsSettings": tlsS(), "httpupgradeSettings": map[string]any{"path": "/hu"}}},
			map[string]any{"listen": "127.0.0.1", "port": labPorts["trojan_xhttp"], "protocol": "trojan",
				"settings":       map[string]any{"clients": []any{map[string]any{"password": k.uuid}}},
				"streamSettings": map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": tlsS(), "xhttpSettings": map[string]any{"path": "/tx", "mode": "auto"}}},
			map[string]any{"listen": "127.0.0.1", "port": labPorts["hysteria2"], "protocol": "hysteria",
				"settings": map[string]any{"version": 2, "clients": []any{map[string]any{"auth": k.uuid}}},
				"streamSettings": map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tlsS("h3"),
					"hysteriaSettings": map[string]any{"version": 2}}},
			// Hysteria2 с Salamander — как вход от панели (VPN-system internal/nodeagent/managed_inbounds.go).
			map[string]any{"listen": "127.0.0.1", "port": labPorts["hysteria2_salamander"], "protocol": "hysteria",
				"settings": map[string]any{"version": 2, "clients": []any{map[string]any{"auth": k.uuid}}},
				"streamSettings": map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tlsS("h3"),
					"hysteriaSettings": map[string]any{"version": 2},
					"finalmask": map[string]any{"udp": []any{map[string]any{"type": "salamander",
						"settings": map[string]any{"password": labSalamander}}}}}},
		},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("127.0.0.1:%d", targetPort)}},
			map[string]any{"tag": "dns-out", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("127.0.0.1:%d", dnsPort)}}},
		"routing": map[string]any{"rules": []any{map[string]any{"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"}}},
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
			map[string]any{"type": "shadowtls", "tag": "stls", "listen": "127.0.0.1", "listen_port": labPorts["ss_shadowtls"],
				"version": 3, "users": []any{map[string]any{"password": k.stlsPassword}}, "strict_mode": true,
				"handshake": map[string]any{"server": "127.0.0.1", "server_port": donorPort}, "detour": "ss"},
			map[string]any{"type": "shadowsocks", "tag": "ss", "method": "2022-blake3-aes-128-gcm", "password": k.ssServer,
				"users": []any{map[string]any{"name": "u", "password": k.ssUser}}},
			map[string]any{"type": "tuic", "tag": "tuic", "listen": "127.0.0.1", "listen_port": labPorts["tuic"],
				// Как вход sing-box ноды (VPN-system nodeagent, singBoxPanelConfig): имя пользователя — UUID устройства.
				"users": []any{map[string]any{"name": k.uuid, "uuid": k.uuid, "password": k.uuid}}, "congestion_control": "bbr",
				"tls": map[string]any{"enabled": true, "certificate": k.certPEM, "key": k.keyPEM, "alpn": []string{"h3"}}},
			map[string]any{"type": "anytls", "tag": "anytls", "listen": "127.0.0.1", "listen_port": labPorts["anytls"],
				"users": []any{map[string]any{"name": k.uuid, "password": k.uuid}}, "tls": tlsIn},
		},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{"rules": []any{
			map[string]any{"inbound": []string{"ss", "tuic", "anytls"}, "port": 53, "action": "route",
				"outbound": "direct", "override_address": "127.0.0.1", "override_port": dnsPort},
			map[string]any{"inbound": []string{"ss", "tuic", "anytls"}, "action": "route",
				"outbound": "direct", "override_address": "127.0.0.1", "override_port": targetPort}}},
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
		var q mdns.Msg
		if q.Unpack(buf[:size]) != nil || len(q.Question) != 1 {
			continue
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
		if err == nil {
			pc.WriteTo(out, from) //nolint:errcheck // клиент повторит запрос
		}
	}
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

// listeningTCP — слушающие TCP-сокеты пространства имён (/proc/net/tcp, tcp6: состояние 0A).
func listeningTCP(t *testing.T) []string {
	var out []string
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if os.IsNotExist(err) && f == "/proc/net/tcp6" {
			continue // IPv6 в этом ядре выключен
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) > 3 && fields[3] == "0A" {
				out = append(out, fields[1])
			}
		}
	}
	slices.Sort(out)
	return out
}

// startLab — серверы пространства имён: цель HTTP за нодами, донор TLS, цели «мимо VPN» (HTTP на directIP и
// directHostIP, HTTPS и HTTP/3 на directHostIP), резолвер туннеля и серверы нод (Xray-core, sing-box, amneziawg-go).
func startLab(t *testing.T, k labKeys) {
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
	tl, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatal(err)
	}
	serve(t, tl, target())
	cert, err := tls.X509KeyPair([]byte(k.certPEM), []byte(k.keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	dl, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", donorPort), &tls.Config{Certificates: []tls.Certificate{cert},
		NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	serve(t, dl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "donor") }))
	// Цель «мимо VPN»: адреса на lo, ответ "direct". Пакет клиента к ним всё равно идёт в TUN (таблица 100), и только
	// правило маршрута sing-box выводит его наружу через direct (сокет с protect).
	run(t, "ip", "addr", "add", directIP+"/32", "dev", "lo")
	run(t, "ip", "addr", "add", directHostIP+"/32", "dev", "lo")
	for _, ip := range []string{directIP, directHostIP} {
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(directPort)))
		if err != nil {
			t.Fatal(err)
		}
		serve(t, l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }))
	}
	startDirectTLS(t, cert)
	dpc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", dnsPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dpc.Close() })
	go serveDNS(dpc, &dnsQueries)
	labHopNFT(t)
	startXrayServer(t, k)
	startSingBoxServer(t, k)
	startAWGServer(t, k)
	time.Sleep(200 * time.Millisecond)
}

// labHopNFT — перенаправление диапазона смены портов на вход hysteria2_salamander и набор портов, на которые шли пакеты.
func labHopNFT(t *testing.T) {
	except := make([]string, len(labHopExcept))
	for i, p := range labHopExcept {
		except[i] = strconv.Itoa(p)
	}
	script := fmt.Sprintf(`table inet lab_hop {
  set hy2_seen { type inet_service; flags dynamic; }
  set hop_except { type inet_service; elements = { %s }; }
  chain output {
    type nat hook output priority dstnat; policy accept;
    udp dport %d-%d add @hy2_seen { udp dport }
    udp dport @hop_except accept
    udp dport %d-%d redirect to :%d
  }
}
`, strings.Join(except, ", "), labHopFrom, labHopTo, labHopFrom, labHopTo, labPorts["hysteria2_salamander"])
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft (hysteria2 port hopping in the lab): %v: %s", err, out)
	}
}

// hopPortsSeen — порты диапазона смены портов, на которые шли пакеты клиента.
func hopPortsSeen(t *testing.T) []int {
	out, err := exec.Command("nft", "-j", "list", "set", "inet", "lab_hop", "hy2_seen").Output()
	if err != nil {
		t.Fatalf("nft list set: %v", err)
	}
	var parsed struct {
		Nftables []struct {
			Set *struct {
				Elem []int `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("nft -j: %v: %s", err, out)
	}
	for _, item := range parsed.Nftables {
		if item.Set != nil {
			slices.Sort(item.Set.Elem)
			return item.Set.Elem
		}
	}
	return nil
}

func liveProfiles(t *testing.T) {
	fd := setupNetns(t)
	k := newKeys(t)
	startLab(t, k)
	before := listeningTCP(t)

	cfg := labFeed(k)
	feed, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &labPlatform{}
	// Резолвер туннеля — UDP-сервер «за нодой» (в жизни — DoH 1.1.1.1, решение Д8): до него клиент может дойти только
	// через вход.
	opts := Options{DNS: "udp://" + labDNS + ":53", WGPrivateKey: k.awgClientPriv, CacheDir: t.TempDir(), LogLevel: cmpOr(os.Getenv("TAYRA_LIVE_LOG"), "warn"),
		Network: NetworkOptions{Name: "lo", Index: 1, Type: "other"}, OwnPackage: "com.tayravpn.app"}
	order := []string{"lab-1/vless-reality", "lab-1/vless-xhttp", "lab-1/trojan-ws", "lab-1/trojan-raw", "lab-1/trojan-grpc",
		"lab-1/trojan-httpupgrade", "lab-1/trojan-xhttp", "lab-1/hysteria2", "lab-1/hysteria2-salamander", "lab-2/shadowtls", "lab-2/tuic", "lab-2/anytls",
		"lab-2/amneziawg", "lab-1/vless-reality"}
	var tn *Tunnel
	defer func() {
		if tn != nil {
			if err := tn.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, l := range p.logs {
			for _, secret := range []string{labHost, "127.0.0.1", k.uuid, k.realPub, k.ssServer, k.ssUser, k.stlsPassword, k.awgServerPub, labSalamander} {
				if strings.Contains(l, secret) {
					t.Errorf("journal line leaks a server parameter: %q", l)
				}
			}
			t.Log("journal: " + l)
		}
	}()
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	expectClient := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		ExpectContinueTimeout: 10 * time.Second}}
	if only := os.Getenv("TAYRA_LIVE_ONLY"); only != "" {
		order = strings.Split(only, ",")
	}
	var report []string
	for i, key := range order {
		protects := p.protects.Load()
		if i == 0 {
			opts.Endpoint = key
			tn, err = Start(context.Background(), fd, feed, opts, p)
			if err != nil {
				t.Fatalf("start %s: %v", key, err)
			}
		} else if err := tn.Select(key); err != nil {
			t.Fatalf("select %s: %v", key, err)
		}
		pr, err := tn.Probe(context.Background(), key, "http://"+labTarget+"/generate_204", 15*time.Second)
		if err != nil || pr.Status != http.StatusNoContent {
			t.Errorf("%s: probe %+v: %v", key, pr, err)
			continue
		}
		addrs, err := resolveViaTunnel(context.Background())
		if err != nil || !slices.Equal(addrs, []string{labTarget}) {
			t.Errorf("%s: DNS through the tunnel: %v %v", key, addrs, err)
			continue
		}
		if err := checkDirect(client); err != nil {
			t.Errorf("%s: routing rules: %v", key, err)
			continue
		}
		start := time.Now()
		resp, err := client.Get(fmt.Sprintf("http://%s/down?n=%d", labTarget, downBytes))
		if err != nil {
			t.Errorf("%s: download: %v", key, err)
			continue
		}
		n := 0
		br := bufio.NewReader(resp.Body)
		for {
			c, err := br.ReadByte()
			if err != nil {
				break
			}
			if c != byte(n%251) {
				t.Errorf("%s: download corrupted at %d", key, n)
				break
			}
			n++
		}
		resp.Body.Close()
		down := time.Since(start)
		if n != downBytes {
			t.Errorf("%s: downloaded %d of %d bytes", key, n, downBytes)
			continue
		}
		body := make([]byte, upBytes)
		for j := range body {
			body[j] = byte(j % 251)
		}
		start = time.Now()
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/up", labTarget), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		xrayTrojan := key == "lab-1/trojan-xhttp"
		if xrayTrojan {
			// Известная ошибка Xray-core 26.3.27 (та же версия на нодах): выход Trojan рвёт соединение, если первая
			// порция данных больше ~8 КБ (proxy/trojan ConnWriter → BufferedWriter.Write → ErrBufferFull). Trojan по
			// XHTTP остаётся у Xray (в sing-box XHTTP нет); здесь тело идёт после «100 Continue», как после рукопожатия
			// TLS. Остальные транспорты Trojan — у sing-box, ему это не нужно. docs/02-engines.md, «Известные ошибки».
			req.Header.Set("Expect", "100-continue")
		}
		resp, err = expectClient.Do(req)
		if err != nil {
			t.Errorf("%s: upload: %v", key, err)
			continue
		}
		got, _ := io.ReadAll(resp.Body) //nolint:errcheck // пустой ответ — ошибка ниже
		resp.Body.Close()
		if string(got) != strconv.Itoa(upBytes) {
			t.Errorf("%s: upload answer %q", key, got)
			continue
		}
		up := time.Since(start)
		// Первая запись 64 КБ сразу после подключения. Trojan-клиент Xray 26.3.27 её обрывает (тест ждёт обрыва, пока
		// версия та же: исправление в Xray v26.9.9 — повод вернуть Trojan по XHTTP в проверку и обновить docs/02);
		// sing-box и остальные профили её передают.
		err = firstWrite(firstWriteBytes)
		first := "64 KiB first write ok"
		switch {
		case xrayTrojan && err == nil:
			t.Errorf("%s: first write of %d bytes passed through the Xray %s Trojan client: XTLS/Xray-core#5287 is not "+
				"reproduced, update docs/02-engines.md and singbox.TrojanTakeover", key, firstWriteBytes, engine.XrayVersion)
		case xrayTrojan:
			first = "64 KiB first write breaks as known (Xray Trojan client, XTLS/Xray-core#5287)"
			t.Logf("%s: first write of %d bytes through the Xray Trojan client: %v", key, firstWriteBytes, err)
		case err != nil:
			t.Errorf("%s: first write of %d bytes: %v", key, firstWriteBytes, err)
			continue
		}
		if p.protects.Load() == protects && i < len(order)-1 {
			t.Errorf("%s: no engine socket went through protect", key)
		}
		st := tn.Status()
		if st.Selected != key {
			t.Errorf("%s: status selected %s", key, st.Selected)
		}
		report = append(report, fmt.Sprintf("%s: probe %d ms (warm-up %d ms), DNS via tunnel ok, rules direct ok, 10 MiB down %.1f MiB/s, 1 MiB up %.1f MiB/s, %s, ipv6=%t, protect calls +%d",
			key, pr.Millis, pr.WarmupMillis, float64(downBytes)/(1<<20)/down.Seconds(), float64(upBytes)/(1<<20)/up.Seconds(), first, st.IPv6,
			p.protects.Load()-protects))
	}
	// Hysteria2 с Salamander и сменой портов: соединение переживает несколько смен порта (пакеты шли не меньше чем на
	// два порта диапазона), и после них данные идут.
	if os.Getenv("TAYRA_LIVE_ONLY") == "" || slices.Contains(order, "lab-1/hysteria2-salamander") {
		const key = "lab-1/hysteria2-salamander"
		if err := tn.Select(key); err != nil {
			t.Fatalf("select %s: %v", key, err)
		}
		// Порт меняется раз в labHopInterval, но клиент выбирает его случайно и может остаться на прежнем: окно —
		// не меньше трёх интервалов (смены переживаются), дальше — до второго порта, но не дольше шести интервалов.
		// Раньше окно было ровно три интервала, и тест изредка ловил клиента на одном порту (CI v0.1.17).
		start := time.Now()
		minEnd := start.Add(3*labHopInterval*time.Second + 2*time.Second)
		maxEnd := start.Add(6*labHopInterval*time.Second + 2*time.Second)
		for now := time.Now(); now.Before(maxEnd); now = time.Now() {
			if !now.Before(minEnd) && len(hopPortsSeen(t)) >= 2 {
				break
			}
			if err := firstWrite(firstWriteBytes); err != nil {
				t.Errorf("%s: transfer while hopping: %v", key, err)
				break
			}
			time.Sleep(time.Second)
		}
		seen := hopPortsSeen(t)
		hitExcept := slices.ContainsFunc(seen, func(p int) bool { return slices.Contains(labHopExcept, p) })
		switch {
		case len(seen) < 2:
			t.Errorf("%s: packets went to %v only: the client did not hop within %d-%d", key, seen, labHopFrom, labHopTo)
		case hitExcept:
			t.Errorf("%s: packets went to %v, some of them to the excepted ports %v", key, seen, labHopExcept)
		default:
			report = append(report, fmt.Sprintf("%s: salamander, transfers across hops ok, ports used %v (except %v untouched)", key, seen, labHopExcept))
		}
	}
	// Вход ShadowTLS без udp_over_tcp: TCP идёт, UDP через вход не передаётся — резолвер туннеля в тесте по UDP, и
	// sing-box отказывает ему сразу (ошибка в журнале sing-box; приложение ответа DNS не получает). В журнале службы —
	// строка о том, что нода UoT не объявила.
	if os.Getenv("TAYRA_LIVE_ONLY") == "" {
		const key = "lab-2/shadowtls-no-uot"
		if err := tn.Select(key); err != nil {
			t.Fatalf("select %s: %v", key, err)
		}
		pr, err := tn.Probe(context.Background(), key, "http://"+labTarget+"/generate_204", 15*time.Second)
		if err != nil || pr.Status != http.StatusNoContent {
			t.Errorf("%s: probe %+v: %v", key, pr, err)
		}
		if err := firstWrite(firstWriteBytes); err != nil {
			t.Errorf("%s: TCP: %v", key, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err := resolveViaTunnel(ctx)
		cancel()
		if err == nil {
			t.Errorf("%s: DNS over UDP went through an endpoint without udp_over_tcp: %v", key, addrs)
		} else {
			report = append(report, fmt.Sprintf("%s: probe %d ms, 64 KiB first write ok, DNS over UDP refused as declared (no udp_over_tcp): %v",
				key, pr.Millis, err))
		}
	}
	p.mu.Lock()
	journal := strings.Join(p.logs, "\n")
	p.mu.Unlock()
	for _, want := range []string{"lab-1/trojan-ws profile=trojan engine=xray runs on the sing-box adapter",
		"lab-2/shadowtls: UDP goes over TCP (udp_over_tcp 2 from the feed)", "lab-2/shadowtls-no-uot: udp_over_tcp is not declared"} {
		if !strings.Contains(journal, want) {
			t.Errorf("journal misses %q", want)
		}
	}
	if strings.Contains(journal, "lab-1/trojan-xhttp profile=trojan engine=xray runs on") {
		t.Error("trojan over xhttp must stay on xray")
	}
	for _, r := range report {
		t.Log(r)
	}
	if after := listeningTCP(t); !slices.Equal(before, after) {
		t.Errorf("tunnel opened listening TCP sockets: before %v, after %v", before, after)
	}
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

// checkDirect — правила ленты: сеть ip_cidr и сайт domain_suffix (имя — из sniff заголовка Host) идут мимо VPN.
// Через VPN тот же адрес не отвечал бы "direct": серверы нод ведут всё к цели HTTP.
func checkDirect(c *http.Client) error {
	for _, u := range []struct{ url, host string }{
		{fmt.Sprintf("http://%s:%d/", directIP, directPort), ""},
		{fmt.Sprintf("http://%s:%d/", directHostIP, directPort), directHost},
	} {
		req, err := http.NewRequest(http.MethodGet, u.url, nil)
		if err != nil {
			return err
		}
		if u.host != "" {
			req.Host = u.host
		}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(b) != "direct" {
			return fmt.Errorf("%s (Host %q): %q %v", u.url, u.host, b, err)
		}
	}
	return nil
}
