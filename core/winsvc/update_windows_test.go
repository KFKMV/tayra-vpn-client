//go:build windows

package winsvc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// LaunchInstaller держит файл неизменным, пока идёт проверка, и не запускает ничего, если проверка отказала (процессов
// тест не запускает).
func TestLaunchInstallerLocksAndRefuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tayra-setup-test.exe")
	if err := os.WriteFile(path, []byte("not an installer"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused := errorf(CodeUpdateHashMismatch, "test refusal")
	err := LaunchInstaller(path, InstallerArgs(`C:\x\install.log`), func(f *os.File) error {
		if w, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			w.Close() // конец проверки
			t.Error("the installer is writable while it is checked")
		}
		if err := os.Rename(path, path+".moved"); err == nil {
			t.Error("the installer can be renamed while it is checked")
		}
		b := make([]byte, 3)
		if _, err := f.Read(b); err != nil || string(b) != "not" {
			t.Errorf("read through the handle: %q %v", b, err)
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Fatalf("LaunchInstaller: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file must stay: %v", err)
	}
}

// Подпись Authenticode: неподписанный файл (сам тест) — отказ; файл с подписью в самом файле (Git для Windows на
// раннере, если есть) — издатель и SHA-256 сертификата.
func TestVerifyAuthenticode(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuthenticode(self); err == nil {
		t.Error("an unsigned test binary verified")
	}
	signed := filepath.Join(os.Getenv("ProgramFiles"), "Git", "cmd", "git.exe")
	if _, err := os.Stat(signed); err != nil {
		t.Skipf("no embedded-signed sample at %s: %v", signed, err)
	}
	s, err := VerifyAuthenticode(signed)
	if err != nil || s.Subject == "" || len(s.CertSHA256) != 64 {
		t.Fatalf("%s: %+v %v", signed, s, err)
	}
	t.Logf("%s: publisher %q, certificate sha256 %s", signed, s.Subject, s.CertSHA256)
}

// Раздел реестра пользователя: чтение и удаление значения автозапуска на временном разделе HKCU этого пользователя.
func TestRegHiveAutostartValue(t *testing.T) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()
	const sub = `Software\TayraCITest\Run`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, sub, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		registry.DeleteKey(registry.CURRENT_USER, sub)                    // конец теста
		registry.DeleteKey(registry.CURRENT_USER, `Software\TayraCITest`) // конец теста
	})
	if err := k.SetStringValue(AutostartValue, `"C:\Program Files\Tayra\Tayra.exe" --tray`); err != nil {
		t.Fatal(err)
	}
	k.Close() // записано
	h := regHive{root: sid}
	v, ok, err := h.ReadString(sub, AutostartValue)
	if err != nil || !ok || !strings.Contains(v, "--tray") {
		t.Fatalf("read: %q %t %v", v, ok, err)
	}
	if del, err := h.DeleteValue(sub, AutostartValue); err != nil || !del {
		t.Fatalf("delete: %t %v", del, err)
	}
	if del, err := h.DeleteValue(sub, AutostartValue); err != nil || del {
		t.Fatalf("delete again: %t %v", del, err)
	}
	if _, ok, err := h.ReadString(`Software\TayraCITest\Missing`, AutostartValue); err != nil || ok {
		t.Fatalf("missing key: %t %v", ok, err)
	}
	profiles, err := registryHives{}.Profiles()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range profiles {
		found = found || strings.EqualFold(p.SID, sid)
	}
	if !found {
		t.Errorf("the current user %s is not among the profiles %v", sid, profiles)
	}
}
