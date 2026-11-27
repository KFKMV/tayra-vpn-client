//go:build !windows

package winsvc

import "syscall"

// Ошибки соединения проверки сети мимо туннеля (tcpKind, netcheck.go) вне Windows: служба — только Windows, а здесь —
// разбор для тестов на Linux (коды Windows — netcheck_errno_windows.go). denied — EACCES и EPERM (отказ фильтра
// iptables/nftables с reject-with icmp-admin-prohibited и запрет сокета).
var (
	deniedErrnos      = []error{syscall.EACCES, syscall.EPERM}
	refusedErrnos     = []error{syscall.ECONNREFUSED}
	resetErrnos       = []error{syscall.ECONNRESET, syscall.EPIPE}
	unreachableErrnos = []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH}
)
