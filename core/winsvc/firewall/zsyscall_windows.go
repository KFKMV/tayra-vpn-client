// Вызовы fwpuclnt.dll в виде mkwinsyscall: из wireguard-windows v1.1.1 (tunnel/firewall/zsyscall_windows.go, MIT,
// WireGuard LLC), дополнены (Tayra) вызовами удаления, перечисления и поиска объектов — по описаниям в syscall_windows.go.

package firewall

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var _ unsafe.Pointer

// Функции FWPM возвращают код ошибки (DWORD, FWP_E_* или Win32) значением, а не через GetLastError: ошибка здесь —
// syscall.Errno(r1). В wireguard-windows — errnoErr(GetLastError), этого различия там не нужно (там важно лишь «ошибка
// или нет»), а службе нужны коды «не найден» и «уже есть» (firewall_windows.go).

var (
	modfwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineClose0             = modfwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmEngineOpen0              = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmFilterAdd0               = modfwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterCreateEnumHandle0  = modfwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterDeleteById0        = modfwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterDestroyEnumHandle0 = modfwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmFilterEnum0              = modfwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFreeMemory0              = modfwpuclnt.NewProc("FwpmFreeMemory0")
	procFwpmGetAppIdFromFileName0    = modfwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmProviderAdd0             = modfwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0     = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmProviderGetByKey0        = modfwpuclnt.NewProc("FwpmProviderGetByKey0")
	procFwpmSubLayerAdd0             = modfwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0     = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmSubLayerGetByKey0        = modfwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmTransactionAbort0        = modfwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmTransactionBegin0        = modfwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0       = modfwpuclnt.NewProc("FwpmTransactionCommit0")
)

func fwpmEngineClose0(engineHandle uintptr) (err error) {
	return call(procFwpmEngineClose0, uintptr(engineHandle))
}

func fwpmEngineOpen0(serverName *uint16, authnService wtRpcCAuthN, authIdentity *uintptr, session *wtFwpmSession0, engineHandle unsafe.Pointer) (err error) {
	return call(procFwpmEngineOpen0, uintptr(unsafe.Pointer(serverName)), uintptr(authnService), uintptr(unsafe.Pointer(authIdentity)), uintptr(unsafe.Pointer(session)), uintptr(engineHandle))
}

func fwpmFilterAdd0(engineHandle uintptr, filter *wtFwpmFilter0, sd uintptr, id *uint64) (err error) {
	return call(procFwpmFilterAdd0, uintptr(engineHandle), uintptr(unsafe.Pointer(filter)), uintptr(sd), uintptr(unsafe.Pointer(id)))
}

func fwpmFreeMemory0(p unsafe.Pointer) {
	syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(p)) //nolint:errcheck // FwpmFreeMemory0 — void: ошибки нет
}

// call — вызов FWPM: код ошибки — значение r1 (DWORD), GetLastError (третий результат SyscallN) эти функции не ставят.
func call(p *windows.LazyProc, args ...uintptr) error {
	r1, _, _ := syscall.SyscallN(p.Addr(), args...) //nolint:errcheck // код ошибки FWPM — r1, а не GetLastError
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func fwpmGetAppIdFromFileName0(fileName *uint16, appID unsafe.Pointer) (err error) {
	return call(procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(fileName)), uintptr(appID))
}

func fwpmProviderAdd0(engineHandle uintptr, provider *wtFwpmProvider0, sd uintptr) (err error) {
	return call(procFwpmProviderAdd0, uintptr(engineHandle), uintptr(unsafe.Pointer(provider)), uintptr(sd))
}

func fwpmSubLayerAdd0(engineHandle uintptr, subLayer *wtFwpmSublayer0, sd uintptr) (err error) {
	return call(procFwpmSubLayerAdd0, uintptr(engineHandle), uintptr(unsafe.Pointer(subLayer)), uintptr(sd))
}

func fwpmTransactionAbort0(engineHandle uintptr) (err error) {
	return call(procFwpmTransactionAbort0, uintptr(engineHandle))
}

func fwpmTransactionBegin0(engineHandle uintptr, flags uint32) (err error) {
	return call(procFwpmTransactionBegin0, uintptr(engineHandle), uintptr(flags))
}

func fwpmTransactionCommit0(engineHandle uintptr) (err error) {
	return call(procFwpmTransactionCommit0, uintptr(engineHandle))
}

func fwpmFilterCreateEnumHandle0(engineHandle uintptr, template uintptr, enumHandle *uintptr) (err error) {
	return call(procFwpmFilterCreateEnumHandle0, uintptr(engineHandle), uintptr(template), uintptr(unsafe.Pointer(enumHandle)))
}

func fwpmFilterDeleteById0(engineHandle uintptr, id uint64) (err error) {
	return call(procFwpmFilterDeleteById0, uintptr(engineHandle), uintptr(id))
}

func fwpmFilterDestroyEnumHandle0(engineHandle uintptr, enumHandle uintptr) (err error) {
	return call(procFwpmFilterDestroyEnumHandle0, uintptr(engineHandle), uintptr(enumHandle))
}

func fwpmFilterEnum0(engineHandle uintptr, enumHandle uintptr, numEntriesRequested uint32, entries unsafe.Pointer, numEntriesReturned *uint32) (err error) {
	return call(procFwpmFilterEnum0, uintptr(engineHandle), uintptr(enumHandle), uintptr(numEntriesRequested), uintptr(entries), uintptr(unsafe.Pointer(numEntriesReturned)))
}

func fwpmProviderDeleteByKey0(engineHandle uintptr, key *windows.GUID) (err error) {
	return call(procFwpmProviderDeleteByKey0, uintptr(engineHandle), uintptr(unsafe.Pointer(key)))
}

func fwpmProviderGetByKey0(engineHandle uintptr, key *windows.GUID, provider unsafe.Pointer) (err error) {
	return call(procFwpmProviderGetByKey0, uintptr(engineHandle), uintptr(unsafe.Pointer(key)), uintptr(provider))
}

func fwpmSubLayerDeleteByKey0(engineHandle uintptr, key *windows.GUID) (err error) {
	return call(procFwpmSubLayerDeleteByKey0, uintptr(engineHandle), uintptr(unsafe.Pointer(key)))
}

func fwpmSubLayerGetByKey0(engineHandle uintptr, key *windows.GUID, subLayer unsafe.Pointer) (err error) {
	return call(procFwpmSubLayerGetByKey0, uintptr(engineHandle), uintptr(unsafe.Pointer(key)), uintptr(subLayer))
}
