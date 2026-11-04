//go:build windows

package winsvc

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Первый ли это запуск службы после включения Windows (для «Подключать VPN при включении компьютера», bootconnect.go):
// служба создаёт временный (volatile) раздел реестра BootMark в своём разделе службы. Временный раздел Windows держит
// только в памяти и не сохраняет: после перезагрузки его нет. Создан сейчас — первый запуск в эту загрузку; уже был —
// служба уже запускалась (перезапуск после сбоя, «Перезапустить» в «Службах»). Это документированное поведение
// RegCreateKeyExW с REG_OPTION_VOLATILE, без оценки времени работы Windows и её часов.
//
// Раздел — внутри HKLM\SYSTEM\CurrentControlSet\Services\TayraVpn: его пишут только SYSTEM и администраторы, и он
// уходит вместе со службой при удалении (tayra-service.exe uninstall, установщик W4). С быстрым запуском Windows
// («Завершение работы» — это гибернация ядра) служба не перезапускается вовсе и метка не нужна: после пробуждения VPN
// возвращается в то состояние, которое было (решение владельца 03.11.2026; onPowerEvent, service.Machine.Resumed), docs/08.
const bootMarkKey = `SYSTEM\CurrentControlSet\Services\` + ServiceName + `\BootMark`

// Значения winreg.h, которых нет в golang.org/x/sys/windows.
const (
	regOptionVolatile    = 0x1
	regCreatedNewKey     = 0x1
	keyQueryValue        = 0x1
	regCreateKeyExResult = 0 // ERROR_SUCCESS
)

var procRegCreateKeyExW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// firstStartInBoot — метка BootMark создана этим вызовом (первый запуск службы с включения Windows).
func firstStartInBoot() (bool, error) {
	return createVolatileKey(windows.HKEY_LOCAL_MACHINE, bootMarkKey)
}

// createVolatileKey — временный раздел root\key: true — создан этим вызовом, false — уже был в эту загрузку Windows.
func createVolatileKey(root windows.Handle, keyPath string) (bool, error) {
	path, err := windows.UTF16PtrFromString(keyPath)
	if err != nil {
		return false, fmt.Errorf("boot mark key name: %w", err)
	}
	var key windows.Handle
	var disposition uint32
	// RegCreateKeyExW возвращает код ошибки сам (не через GetLastError): третье значение Call не нужно.
	r, _, _ := procRegCreateKeyExW.Call(uintptr(root), //nolint:errcheck // код — в r
		uintptr(unsafe.Pointer(path)), 0, 0, regOptionVolatile, keyQueryValue, 0, uintptr(unsafe.Pointer(&key)),
		uintptr(unsafe.Pointer(&disposition)))
	if r != regCreateKeyExResult {
		return false, fmt.Errorf("volatile registry key %s: %w", keyPath, windows.Errno(r))
	}
	if err := windows.RegCloseKey(key); err != nil {
		return false, fmt.Errorf("close the boot mark key: %w", err)
	}
	return disposition == regCreatedNewKey, nil
}
