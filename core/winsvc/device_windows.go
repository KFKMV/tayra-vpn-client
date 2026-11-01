//go:build windows

package winsvc

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// machineModel — производитель и модель компьютера из строк BIOS (SMBIOS), которые Windows кладёт в
// HKLM\HARDWARE\DESCRIPTION\System\BIOS (их же показывает «Сведения о системе»). Это те же сведения, что «Производитель
// Модель» Android: имя устройства по умолчанию, не идентификатор.
func machineModel() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE)
	if err != nil {
		return "", fmt.Errorf("bios registry key: %w", err)
	}
	defer k.Close() //nolint:errcheck // ключ только читался; ошибка закрытия ничего не меняет
	man, _, merr := k.GetStringValue("SystemManufacturer")
	prod, _, perr := k.GetStringValue("SystemProductName")
	if merr != nil && perr != nil {
		return "", fmt.Errorf("bios strings: %w", merr)
	}
	return modelName(man, prod), nil
}
