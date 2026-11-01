//go:build windows && with_gvisor

package winsvc

import (
	"net/netip"
	"os"
	"testing"

	tun "github.com/sagernet/sing-tun"
)

// TestWintunRecon — разведка для W1 (не проверка готовой функции): создаётся ли адаптер Wintun (DLL вшита в sing-tun,
// internal/wintun) на этой машине. Без маршрутов (AutoRoute выключен) и DNS: только адаптер с адресом из 198.18.0.0/15
// (сеть для тестов, RFC 2544) и его удаление. Тест меняет сеть компьютера — идёт только с TAYRA_WINTUN_RECON=1 (CI);
// итог — в выводе, шаг CI с continue-on-error пишет его в сводку.
func TestWintunRecon(t *testing.T) {
	if os.Getenv("TAYRA_WINTUN_RECON") != "1" {
		t.Skip("TAYRA_WINTUN_RECON is not 1: the test would create a network adapter on this machine")
	}
	dev, err := tun.New(tun.Options{Name: "TayraRecon", Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		MTU: 1500, DNSMode: tun.DNSModeDisabled})
	if err != nil {
		t.Fatalf("wintun adapter is not created: %v", err)
	}
	t.Log("wintun adapter created")
	if err := dev.Close(); err != nil {
		t.Fatalf("wintun adapter is not closed: %v", err)
	}
	t.Log("wintun adapter closed")
}
