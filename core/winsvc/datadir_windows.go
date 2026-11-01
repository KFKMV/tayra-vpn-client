//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// EnsureDataDir — папка данных root с ACL sddl (DataDirSDDL у службы, ConsoleDataDirSDDL у --console) и папки
// subdirs внутри (state, log — наследуют ACL). Нет папки — создаётся сразу с ACL (CreateDirectory с дескриптором, без
// окна, когда она открыта всем). Есть — проверяется и получает ACL заново:
//   - точка повторной обработки (junction, символьная ссылка) — отказ: иначе запись ACL ушла бы в чужую папку;
//   - владелец не SYSTEM, не администраторы и не учётная запись самой службы — отказ: в ProgramData папку может создать
//     любой пользователь, и как владелец он вернул бы себе доступ. Такую папку убирает администратор (установщик W4
//     создаёт её сам до первого запуска службы); причина — в ошибке, служба не стартует молча с чужой папкой.
func EnsureDataDir(root, sddl string, subdirs ...string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("data dir security descriptor: %w", err)
	}
	self, err := processUser()
	if err != nil {
		return err
	}
	created, err := ensureDir(root, sd, self)
	if err != nil {
		return err
	}
	if !created {
		dacl, _, err := sd.DACL()
		if err != nil {
			return fmt.Errorf("data dir dacl: %w", err)
		}
		// Защищённый DACL на корень; наследуемые записи Windows раздаёт папкам и файлам внутри.
		if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			return fmt.Errorf("data dir %s: set acl: %w", root, err)
		}
	}
	for _, sub := range subdirs {
		if _, err := ensureDir(filepath.Join(root, sub), nil, self); err != nil {
			return err
		}
	}
	return nil
}

// ensureDir — папка path есть (created — создана сейчас, с дескриптором sd или с наследуемым ACL при sd == nil).
func ensureDir(path string, sd *windows.SECURITY_DESCRIPTOR, self *windows.SID) (created bool, err error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, fmt.Errorf("data dir %s: %w", path, err)
	}
	attrs, err := windows.GetFileAttributes(p16)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		var sa *windows.SecurityAttributes
		if sd != nil {
			sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		}
		if err := windows.CreateDirectory(p16, sa); err != nil {
			return false, fmt.Errorf("data dir %s: create: %w", path, err)
		}
		return true, nil
	case err != nil:
		return false, fmt.Errorf("data dir %s: attributes: %w", path, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, fmt.Errorf("data dir %s is a reparse point (junction or link): refused", path)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false, fmt.Errorf("data dir %s is not a directory", path)
	}
	osd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("data dir %s: owner: %w", path, err)
	}
	owner, _, err := osd.Owner()
	if err != nil {
		return false, fmt.Errorf("data dir %s: owner: %w", path, err)
	}
	if !trustedOwner(owner, self) {
		return false, fmt.Errorf("data dir %s is owned by %s, not SYSTEM, the administrators or the service account: refused (remove it as an administrator)", path, owner)
	}
	return false, nil
}

func trustedOwner(owner, self *windows.SID) bool {
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		owner.Equals(self)
}

// processUser — SID учётной записи процесса (SYSTEM у службы).
func processUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("process user: %w", err)
	}
	return u.User.Sid.Copy()
}
