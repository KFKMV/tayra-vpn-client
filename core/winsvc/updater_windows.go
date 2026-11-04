//go:build windows

package winsvc

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Единственный запуск процесса в службе (правила проекта, «Служба не запускает процессы»; docs/08-windows-architecture.md,
// «Обновление»): свой установщик обновления, скачанный службой в её папку и проверенный по подписанному списку версий
// (update.go) и, где положено, по Authenticode (signing.go). Других запусков нет: forbidigo (core/.golangci.yml)
// разрешает windows.CreateProcess только в этом файле. Причина исключения: заменить файлы в Program Files и службу может
// только процесс с правами администратора, а интерфейс работает без них (asInvoker) — значит, установщик обновления
// запускает служба, и только после проверок.

// LaunchInstaller — InstallerLauncher службы: открыть установщик path на чтение с FILE_SHARE_READ (пока дескриптор
// открыт, файл никто не изменит, не удалит и не переименует — проверка и запуск видят один и тот же файл), вызвать
// check (SHA-256 и Authenticode), затем CreateProcess: без наследования дескрипторов, без окна, в своей группе
// процессов, рабочая папка — папка установщика. Установщик идёт дальше без службы (останавливает её сам).
func LaunchInstaller(path string, args []string, check InstallerCheck) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errorf(CodeUpdateInstallerFailed, "installer path: %v", err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errorf(CodeUpdateStorageFailed, "open the installer: %v", err)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close() //nolint:errcheck // файл только читался; дескриптор держал его неизменным до запуска
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errorf(CodeUpdateStorageFailed, "the installer is not a regular file: %v", err)
	}
	if err := check(f); err != nil {
		return err
	}
	cmd, err := windows.UTF16PtrFromString(CommandLine(path, args))
	if err != nil {
		return errorf(CodeUpdateInstallerFailed, "command line: %v", err)
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return errorf(CodeUpdateInstallerFailed, "installer folder: %v", err)
	}
	si := &windows.StartupInfo{Flags: windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE}
	si.Cb = uint32(unsafe.Sizeof(*si))
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_UNICODE_ENVIRONMENT)
	if err := windows.CreateProcess(p, cmd, nil, nil, false, flags, nil, dir, si, &pi); err != nil {
		return errorf(CodeUpdateInstallerFailed, "CreateProcess: %v", err)
	}
	// Дескрипторы процесса и потока службе не нужны: установщик живёт дольше неё. Запуск уже удался — ошибку закрытия
	// нельзя вернуть как отказ (служба удалила бы файл работающего установщика); она меняет только то, что дескриптор
	// останется открытым до остановки службы, которую и так сделает установщик.
	windows.CloseHandle(pi.Thread)  //nolint:errcheck // см. выше: установщик запущен, незакрытый дескриптор уйдёт с процессом службы
	windows.CloseHandle(pi.Process) //nolint:errcheck // см. выше
	return nil
}
