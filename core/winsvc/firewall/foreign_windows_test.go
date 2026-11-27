//go:build windows

package firewall

import (
	"os"
	"strings"
	"testing"
)

// TestForeignConnectBlocks — чужие фильтры блокировки читаются своей сессией без ошибки (нужны права администратора:
// только с TAYRA_WINDOWS_WFP_TEST=1, CI windows.yml); свои фильтры службы и provider Windows в список не входят.
func TestForeignConnectBlocks(t *testing.T) {
	if os.Getenv("TAYRA_WINDOWS_WFP_TEST") != "1" {
		t.Skip("TAYRA_WINDOWS_WFP_TEST is not 1: reading the WFP filter list needs an administrator")
	}
	list, err := ForeignConnectBlocks()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range list {
		if b.Name == displayName || microsoftName(b.Name) || b.Filters <= 0 || strings.TrimSpace(b.Name) == "" {
			t.Errorf("unexpected blocker %+v", b)
		}
	}
	t.Logf("block filters of other programs at ALE connect: %+v", list)
}
