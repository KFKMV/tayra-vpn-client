//go:build windows

package tunnel

// Точки входа живого теста системы (live_system_windows_test.go, пакет tunnel_test): он собирает runner службы winsvc, а
// winsvc импортирует tunnel — внутренний тест пакета tunnel его импортировать не может.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/engine/singbox"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Адреса лаборатории для теста системы: цель HTTP «за нодой», DNS туннеля как в ленте службы (DoH по IP) и UDP-резолвер
// лаборатории.
const (
	LabTarget = labTarget
	LabDoH    = "https://" + labDoHIP + "/dns-query"
	LabUDPDNS = "udp://" + labDNS + ":53"
)

// LabName — имя, которое резолвер «той стороны» разрешает в LabTarget.
var LabName = strings.TrimSuffix(labName, ".")

// StartSystemLab — серверы лаборатории (Xray-core, sing-box, DoH и UDP-резолвер) на адресе addr и лента для runner
// службы: addr — 127.0.0.1 (сокеты движков привязаны к loopback) или адрес физического интерфейса раннера (сокеты
// привязаны к нему, как у службы).
// Отличия от ленты TestLiveWindows — чтобы лента была формы настоящей: адрес нод — IP (служба разрешает имена нод DNS
// физической сети, имени лаборатории там нет), «Доступ к локальной сети без VPN» включён и tun_exclude — частные сети
// (как у панели при lan_bypass: «lan true, 9 excluded network(s)» в журнале службы), правил direct нет («service
// anywhere false»). Hysteria2 со сменой портов убран (перенаправления портов на Windows в лаборатории нет).
//
// keep — ключи входов «нода/id», которые остаются в ленте (автомат подключения берёт первый из них).
func StartSystemLab(t *testing.T, addr string, keep []string) []byte {
	t.Helper()
	labAddr = addr
	t.Cleanup(func() { labAddr = "127.0.0.1" })
	k := newKeys(t)
	startWindowsLab(t, k)
	cfg := labFeed(k)
	for i, n := range cfg.Nodes {
		cfg.Nodes[i].Endpoints = slices.DeleteFunc(slices.Clone(n.Endpoints), func(e nativev1.Endpoint) bool {
			return e.Endpoint.ID == "hysteria2-salamander" || !slices.Contains(keep, Key(n.Name, e.Endpoint.ID))
		})
		// Выбор устройства — оставленные входы (автомат подключения берёт кандидатов «место и протокол выбраны»).
		cfg.Nodes[i].ChoicePlace = true
		for j := range cfg.Nodes[i].Endpoints {
			cfg.Nodes[i].Endpoints[j].Endpoint.Host = addr
			cfg.Nodes[i].Endpoints[j].ChoiceProtocol = true
		}
	}
	s := cfg.Settings
	s.LANBypass = true
	s.Routing.TunExclude = nil
	for _, p := range singbox.PrivateNets {
		s.Routing.TunExclude = append(s.Routing.TunExclude, p.String())
	}
	s.Routing.Rules = []nativev1.RouteRule{}
	feed, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return feed
}

// SetWindowsTunForTest — сети в TUN (nil — весь IPv4 и IPv6, как у службы) и dns_mode ("" — как у службы) до конца теста.
func SetWindowsTunForTest(t *testing.T, routes []string, dnsMode string) {
	windowsRouteAddress, windowsDNSMode = routes, dnsMode
	t.Cleanup(func() { windowsRouteAddress, windowsDNSMode = nil, "" })
}
