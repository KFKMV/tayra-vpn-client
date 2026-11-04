//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// profileListKey — профили пользователей компьютера (SID → ProfileImagePath).
const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

var (
	modadvapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procRegLoadKeyW   = modadvapi32.NewProc("RegLoadKeyW")
	procRegUnLoadKeyW = modadvapi32.NewProc("RegUnLoadKeyW")
)

// RemoveAutostart — команда remove-autostart (программа удаления, с правами администратора): записи автозапуска
// Tayra.exe appExe у всех пользователей компьютера (autostart_cleanup.go). SeBackupPrivilege и SeRestorePrivilege
// включаются у этого процесса (не у службы) — без них NTUSER.DAT не подгрузить, и тогда убираются записи только тех,
// кто сейчас вошёл (строка вывода).
func RemoveAutostart(appExe string, out func(string)) error {
	if err := EnablePrivileges("SeBackupPrivilege", "SeRestorePrivilege"); err != nil {
		out("autostart: profiles without a signed-in user are not opened (SeBackupPrivilege, SeRestorePrivilege): " + err.Error())
	}
	_, _, err := RemoveAutostartAllUsers(registryHives{}, appExe, out)
	return err
}

// EnablePrivileges — включить права names в токене своего процесса (они должны в нём быть: администратор с
// повышением). Права, которых в токене нет, — ошибка (ERROR_NOT_ALL_ASSIGNED).
func EnablePrivileges(names ...string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("open the process token: %w", err)
	}
	defer tok.Close() //nolint:errcheck // токен только менялся; ошибка закрытия ничего не меняет
	for _, n := range names {
		var luid windows.LUID
		p, err := windows.UTF16PtrFromString(n)
		if err != nil {
			return err
		}
		if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		if err := windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		// AdjustTokenPrivileges «успешен» и без права в токене: тогда GetLastError — ERROR_NOT_ALL_ASSIGNED.
		if errors.Is(windows.GetLastError(), windows.ERROR_NOT_ALL_ASSIGNED) {
			return fmt.Errorf("%s: not held by this process (run as administrator)", n)
		}
	}
	return nil
}

type registryHives struct{}

func (registryHives) Profiles() ([]UserProfile, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close() //nolint:errcheck // раздел только читался
	sids, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var out []UserProfile
	for _, sid := range sids {
		if !IsUserSID(sid) {
			continue
		}
		pk, err := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if err != nil {
			out = append(out, UserProfile{SID: sid})
			continue
		}
		path, _, err := pk.GetStringValue("ProfileImagePath")
		pk.Close() //nolint:errcheck // раздел только читался
		if err == nil {
			path, err = registry.ExpandString(path)
		}
		if err != nil {
			path = ""
		}
		out = append(out, UserProfile{SID: sid, Path: path})
	}
	return out, nil
}

func (registryHives) Open(p UserProfile) (UserHive, bool, func() error, error) {
	if k, err := registry.OpenKey(registry.USERS, p.SID, registry.QUERY_VALUE); err == nil {
		k.Close() //nolint:errcheck // проверка, загружен ли раздел; он остаётся загруженным
		return regHive{root: p.SID}, true, func() error { return nil }, nil
	}
	if p.Path == "" {
		return nil, false, nil, errors.New("the profile folder is unknown (ProfileImagePath)")
	}
	file := filepath.Join(p.Path, "NTUSER.DAT")
	if _, err := os.Stat(file); err != nil {
		return nil, false, nil, fmt.Errorf("NTUSER.DAT: %w", err)
	}
	mount := "TayraUninstall-" + strings.ReplaceAll(p.SID, "-", "")
	mp, err := windows.UTF16PtrFromString(mount)
	if err != nil {
		return nil, false, nil, err
	}
	fp, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return nil, false, nil, err
	}
	// Код итога RegLoadKeyW — возвращаемое значение (r); третье значение Call (GetLastError) у функций реестра не задаётся.
	if r, _, _ := procRegLoadKeyW.Call(uintptr(windows.HKEY_USERS), uintptr(unsafe.Pointer(mp)), uintptr(unsafe.Pointer(fp))); r != 0 { //nolint:errcheck // итог — r (см. выше)
		return nil, false, nil, fmt.Errorf("RegLoadKey: %w", windows.Errno(r))
	}
	unload := func() error {
		if r, _, _ := procRegUnLoadKeyW.Call(uintptr(windows.HKEY_USERS), uintptr(unsafe.Pointer(mp))); r != 0 { //nolint:errcheck // итог — r
			return fmt.Errorf("RegUnLoadKey: %w", windows.Errno(r))
		}
		return nil
	}
	return regHive{root: mount}, false, unload, nil
}

// regHive — раздел HKU\<root>.
type regHive struct{ root string }

func (h regHive) ReadString(path, name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.USERS, h.root+`\`+path, registry.QUERY_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer k.Close() //nolint:errcheck // раздел только читался
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func (h regHive) DeleteValue(path, name string) (bool, error) {
	k, err := registry.OpenKey(registry.USERS, h.root+`\`+path, registry.SET_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer k.Close() //nolint:errcheck // раздел только менялся; ошибка закрытия ничего не меняет
	err = k.DeleteValue(name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	return err == nil, err
}
