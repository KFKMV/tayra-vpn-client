//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Секреты службы (ключ WireGuard/AmneziaWG устройства, токен ленты — W1/W2) в state\ шифруются DPAPI в области
// учётной записи процесса: у службы это LocalSystem, и расшифровать их может только процесс под SYSTEM. Флаг
// CRYPTPROTECT_LOCAL_MACHINE не ставится намеренно: с ним расшифровал бы любой процесс этого компьютера, в том числе
// обычного пользователя. purpose — дополнительная энтропия (имя секрета): блоб одного секрета не расшифруется как другой.
// Резервной копии нет: переустановка Windows или перенос диска теряют секреты — служба тогда создаёт новые (W1).

// Protect — data под DPAPI с энтропией purpose.
func Protect(data []byte, purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("dpapi protect: empty purpose")
	}
	// Пустой секрет — ошибка вызывающего: CryptProtectData не принимает пустые данные (ERROR_INVALID_PARAMETER),
	// а хранить «ничего» под DPAPI незачем.
	if len(data) == 0 {
		return nil, fmt.Errorf("dpapi protect %s: empty secret", purpose)
	}
	in := blob(data)
	ent := blob([]byte(purpose))
	var out windows.DataBlob
	if err := windows.CryptProtectData(in, nil, ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("dpapi protect %s: %w", purpose, err)
	}
	return takeBlob(&out)
}

// Unprotect — расшифровать блоб Protect с той же энтропией purpose. Чужая учётная запись, другой purpose, испорченный
// блоб — ошибка.
func Unprotect(data []byte, purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("dpapi unprotect: empty purpose")
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("dpapi unprotect %s: empty blob", purpose)
	}
	in := blob(data)
	ent := blob([]byte(purpose))
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(in, nil, ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("dpapi unprotect %s: %w", purpose, err)
	}
	return takeBlob(&out)
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

// takeBlob — копия ответа DPAPI в память Go; буфер DPAPI затирается и освобождается (LocalFree).
func takeBlob(b *windows.DataBlob) ([]byte, error) {
	if b.Data == nil {
		return []byte{}, nil
	}
	src := unsafe.Slice(b.Data, b.Size)
	out := make([]byte, len(src))
	copy(out, src)
	clear(src)
	if _, err := windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data))); err != nil {
		return nil, fmt.Errorf("dpapi: free buffer: %w", err)
	}
	return out, nil
}
