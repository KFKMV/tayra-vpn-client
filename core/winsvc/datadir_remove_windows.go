//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// RemoveServiceData — команда remove-data (программа удаления, после uninstall): папка данных службы
// C:\ProgramData\Tayra целиком — секреты под DPAPI (адрес ленты, лента, ключ WireGuard, владелец, идентификатор
// устройства), журнал, кэш, загрузки обновлений. Администратор по ACL папки может только читать её (docs/08, «Хранение»),
// поэтому удаление идёт с SeRestorePrivilege (у администратора с повышением оно есть, команда включает его у своего
// процесса) и FILE_FLAG_BACKUP_SEMANTICS: так Windows разрешает DELETE без права в ACL. Точки повторной обработки
// (ссылки) удаляются сами, без перехода по ним. Нет папки — ничего, строка вывода.
func RemoveServiceData(out func(string)) error {
	dir, err := ServiceDataDir()
	if err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		out("service data: " + dir + " does not exist, nothing to remove")
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0 {
		return fmt.Errorf("%s is a link or a junction: refused (it would remove another folder)", dir)
	}
	if err := EnablePrivileges("SeRestorePrivilege", "SeBackupPrivilege"); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}
	n, err := removeTree(dir)
	if err != nil {
		return fmt.Errorf("remove %s (%d removed before the error): %w", dir, n, err)
	}
	out(fmt.Sprintf("service data: %s removed (%d files and folders)", dir, n))
	return nil
}

func removeTree(path string) (int, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	n := 0
	// Папка (не ссылка) — сначала содержимое.
	if fi.IsDir() && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
		entries, err := os.ReadDir(path)
		if err != nil {
			return 0, err
		}
		for _, e := range entries {
			c, err := removeTree(filepath.Join(path, e.Name()))
			n += c
			if err != nil {
				return n, err
			}
		}
	}
	if err := deleteBackup(path); err != nil {
		return n, fmt.Errorf("%s: %w", path, err)
	}
	return n + 1, nil
}

// fileDispositionInfo — FILE_DISPOSITION_INFO.
type fileDispositionInfo struct{ DeleteFile bool }

func deleteBackup(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h) //nolint:errcheck // файл помечен на удаление; Windows удалит его при закрытии
	info := fileDispositionInfo{DeleteFile: true}
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
}
