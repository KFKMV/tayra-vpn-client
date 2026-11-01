//go:build !windows

package blockcheck

import "syscall"

// Ошибки сокетов Unix (Android, Linux) по подробностям classify: rst, refused, unreachable. На Windows коды другие
// (WSAE*, errno_windows.go).
var (
	resetErrnos       = []error{syscall.ECONNRESET, syscall.EPIPE}
	refusedErrnos     = []error{syscall.ECONNREFUSED}
	unreachableErrnos = []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH}
)
