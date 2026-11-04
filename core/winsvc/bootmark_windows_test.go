//go:build windows

package winsvc

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// TestVolatileBootMark — метка «служба в эту загрузку уже запускалась» (bootmark_windows.go): первый вызов создаёт
// временный раздел, второй его находит. Тест — в разделе пользователя (HKCU), а не в разделе службы.
func TestVolatileBootMark(t *testing.T) {
	parent := fmt.Sprintf(`Software\TayraBootMarkTest-%d`, os.Getpid())
	k, _, err := registry.CreateKey(registry.CURRENT_USER, parent, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := registry.DeleteKey(registry.CURRENT_USER, parent+`\BootMark`); err != nil {
			t.Errorf("delete the test boot mark: %v", err)
		}
		if err := registry.DeleteKey(registry.CURRENT_USER, parent); err != nil {
			t.Errorf("delete the test key: %v", err)
		}
	})
	first, err := createVolatileKey(windows.HKEY_CURRENT_USER, parent+`\BootMark`)
	if err != nil || !first {
		t.Fatalf("first call: %t, %v", first, err)
	}
	again, err := createVolatileKey(windows.HKEY_CURRENT_USER, parent+`\BootMark`)
	if err != nil || again {
		t.Fatalf("second call: %t, %v", again, err)
	}
}
