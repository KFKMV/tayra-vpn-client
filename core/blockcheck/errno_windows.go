//go:build windows

package blockcheck

import "golang.org/x/sys/windows"

// Ошибки сокетов Windows по подробностям classify. Go на Windows отдаёт коды Winsock (WSAE*) и коды Win32, которыми
// завершаются перекрытые операции сокета (ConnectEx, WSARecv): syscall.ECONNRESET и другие константы Unix здесь —
// выдуманные Go значения, и errors.Is с ними на Windows не совпадает. Сопоставление:
//   - rst — WSAECONNRESET, WSAECONNABORTED, WSAESHUTDOWN (запись после закрытия, аналог EPIPE), ERROR_NETNAME_DELETED
//     (64: так WSARecv завершается при RST на перекрытом сокете), ERROR_CONNECTION_ABORTED (1236);
//   - refused — WSAECONNREFUSED, ERROR_CONNECTION_REFUSED (1225, ConnectEx);
//   - unreachable — WSAENETUNREACH, WSAEHOSTUNREACH, ERROR_NETWORK_UNREACHABLE (1231), ERROR_HOST_UNREACHABLE (1232).
//
// Проверка — TestWindowsErrnos (errno_windows_test.go, CI на Windows).
var (
	resetErrnos = []error{windows.WSAECONNRESET, windows.WSAECONNABORTED, windows.WSAESHUTDOWN,
		windows.ERROR_NETNAME_DELETED, windows.ERROR_CONNECTION_ABORTED}
	refusedErrnos     = []error{windows.WSAECONNREFUSED, windows.ERROR_CONNECTION_REFUSED}
	unreachableErrnos = []error{windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.ERROR_NETWORK_UNREACHABLE,
		windows.ERROR_HOST_UNREACHABLE}
)
