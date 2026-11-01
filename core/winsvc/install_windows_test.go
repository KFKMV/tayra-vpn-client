//go:build windows

package winsvc

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestInstallRefusesOutsideProgramFiles — служба не ставится из папки, куда может писать пользователь.
func TestInstallRefusesOutsideProgramFiles(t *testing.T) {
	err := Install(filepath.Join(t.TempDir(), "tayra-service.exe"))
	if err == nil || !strings.Contains(err.Error(), "is not inside") {
		t.Fatalf("install from a temp dir: %v", err)
	}
}

// TestInstallConfig — настройки службы в SCM: путь в кавычках, LocalSystem, автозапуск, SID службы, зависимости,
// восстановление 2 с / 5 с / 30 с, список прав. Тест меняет SCM этого компьютера (ставит и удаляет TayraVpn), поэтому
// идёт только с TAYRA_WINDOWS_SCM_TEST=1 (так его запускает CI на одноразовой машине); без переменной — пропуск с
// причиной.
func TestInstallConfig(t *testing.T) {
	if os.Getenv("TAYRA_WINDOWS_SCM_TEST") != "1" {
		t.Skip("TAYRA_WINDOWS_SCM_TEST is not 1: the test would install the TayraVpn service on this machine")
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(pf, "Tayra CI Test", "tayra-service.exe")
	if err := Install(exe); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Uninstall(); err != nil {
			t.Errorf("uninstall: %v", err)
		}
	})
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect() // конец теста
	s, err := m.OpenService(ServiceName)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() // конец теста
	c, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	if c.BinaryPathName != `"`+exe+`"` {
		t.Errorf("binary path %s, want quoted %s", c.BinaryPathName, exe)
	}
	if c.ServiceStartName != "LocalSystem" || c.StartType != mgr.StartAutomatic || c.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
		t.Errorf("config: account %q, start %d, sid type %d", c.ServiceStartName, c.StartType, c.SidType)
	}
	if !slices.Equal(c.Dependencies, ServiceDependencies) {
		t.Errorf("dependencies %v", c.Dependencies)
	}
	ra, err := s.RecoveryActions()
	if err != nil {
		t.Fatal(err)
	}
	if len(ra) != len(RecoveryDelays) {
		t.Fatalf("recovery actions %+v", ra)
	}
	for i, a := range ra {
		if a.Type != mgr.ServiceRestart || a.Delay != RecoveryDelays[i] {
			t.Errorf("recovery action %d: %+v, want restart after %s", i, a, RecoveryDelays[i])
		}
	}
	if p, err := s.ResetPeriod(); err != nil || p != RecoveryResetSeconds {
		t.Errorf("reset period %d, %v", p, err)
	}
	privs, err := requiredPrivileges(s.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(privs, RequiredPrivileges) {
		t.Errorf("required privileges %v, want %v", privs, RequiredPrivileges)
	}
}
