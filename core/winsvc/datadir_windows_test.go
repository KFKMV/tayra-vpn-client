//go:build windows

package winsvc

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func dacl(t *testing.T, path string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

// protected — у DACL флаг SE_DACL_PROTECTED: разрешения родителя (ProgramData) не наследуются.
func protected(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) bool {
	t.Helper()
	c, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	return c&windows.SE_DACL_PROTECTED != 0
}

// TestDataDirConsoleACL — папка данных создаётся сразу с защищённым DACL, state и log внутри наследуют его; повторный
// вызов на готовой папке — без ошибок; в log можно писать (ACL «SYSTEM и этот пользователь»).
func TestDataDirConsoleACL(t *testing.T) {
	self, err := processUser()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "Tayra")
	spec := ConsoleDataDirSDDL(self.String())
	for i := 0; i < 2; i++ {
		if err := EnsureDataDir(root, spec, "state", "log"); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	if got, want := aceList(t, dacl(t, root)), aceList(t, sddl(t, spec)); !slices.Equal(got, want) || !protected(t, dacl(t, root)) {
		t.Fatalf("root dacl %v (protected %t), want %v", got, protected(t, dacl(t, root)), want)
	}
	// Внутри — только унаследованные записи: своих разрешений у state и log нет.
	for _, sub := range []string{"state", "log"} {
		if d := dacl(t, filepath.Join(root, sub)); !allInherited(t, d) {
			t.Errorf("%s dacl %v: want inherited entries only", sub, aceList(t, d))
		}
	}
	l, err := OpenLog(filepath.Join(root, "log"), 1<<10, 1, LogRetention{Days: 7, From: "the test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Log("info", "test")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestDataDirServiceACL — DACL службы: SYSTEM и NT SERVICE\TayraVpn — полный доступ, администраторы — чтение. После
// проверки тест возвращает себе доступ (как владелец папки), иначе TempDir не удалить.
func TestDataDirServiceACL(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Tayra")
	spec := DataDirSDDL(ServiceSID(ServiceName))
	if err := EnsureDataDir(root, spec); err != nil {
		t.Fatal(err)
	}
	got, want := aceList(t, dacl(t, root)), aceList(t, sddl(t, spec))
	prot := protected(t, dacl(t, root))
	self, err := processUser()
	if err != nil {
		t.Fatal(err)
	}
	rdacl, _, err := sddl(t, ConsoleDataDirSDDL(self.String())).DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, rdacl, nil); err != nil {
		t.Fatalf("restore access: %v", err)
	}
	if !slices.Equal(got, want) || !prot {
		t.Fatalf("service dacl %v (protected %t), want %v", got, prot, want)
	}
}

// TestDataDirRefusesLinks — папка данных — символьная ссылка (или junction) — отказ: ACL ушёл бы в чужую папку.
func TestDataDirRefusesLinks(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "Tayra")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink is not available to this account (%v): the check is not run", err)
	}
	self, err := processUser()
	if err != nil {
		t.Fatal(err)
	}
	err = EnsureDataDir(link, ConsoleDataDirSDDL(self.String()))
	if err == nil || !strings.Contains(err.Error(), "reparse point") {
		t.Fatalf("link accepted: %v", err)
	}
}
