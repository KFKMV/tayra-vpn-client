//go:build windows

package winsvc

import "golang.org/x/sys/windows"

// Ошибки соединения проверки сети мимо туннеля (tcpKind, netcheck.go) на Windows: коды Winsock (WSAE*) и коды Win32, которыми
// завершается ConnectEx (как в core/blockcheck, errno_windows.go). denied — WSAEACCES и ERROR_ACCESS_DENIED: так
// завершается соединение, которое закрыл фильтр WFP на слое ALE connect (kill switch другого VPN, межсетевой экран).
var (
	deniedErrnos  = []error{windows.WSAEACCES, windows.ERROR_ACCESS_DENIED}
	refusedErrnos = []error{windows.WSAECONNREFUSED, windows.ERROR_CONNECTION_REFUSED}
	resetErrnos   = []error{windows.WSAECONNRESET, windows.WSAECONNABORTED, windows.ERROR_NETNAME_DELETED,
		windows.ERROR_CONNECTION_ABORTED}
	unreachableErrnos = []error{windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.ERROR_NETWORK_UNREACHABLE,
		windows.ERROR_HOST_UNREACHABLE}
)
