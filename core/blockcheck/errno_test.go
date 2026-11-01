package blockcheck

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"time"
)

// TestErrnoDetails — ошибки сокетов системы, на которой идёт тест (errno_unix.go или errno_windows.go), в цепочке
// *net.OpError и os.SyscallError дают свои подробности rst, refused, unreachable.
func TestErrnoDetails(t *testing.T) {
	r := &runner{}
	for detail, errs := range map[string][]error{"rst": resetErrnos, "refused": refusedErrnos, "unreachable": unreachableErrnos} {
		if len(errs) == 0 {
			t.Fatalf("%s: no system errors", detail)
		}
		for _, e := range errs {
			err := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", e)}
			if _, got := r.classify(fmt.Errorf("probe: %w", err)); got != detail {
				t.Errorf("%v: detail %s, want %s", e, got, detail)
			}
		}
	}
}

// TestRefusedPort — соединение с закрытым портом на loopback: настоящая ошибка системы — refused (на Windows — код
// Winsock или Win32 от ConnectEx; Windows повторяет SYN до отказа около 2 с).
func TestRefusedPort(t *testing.T) {
	a := closedPort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", a.String())
	if err == nil {
		_ = c.Close() // соединение не ожидалось: тест падает строкой ниже, ошибка закрытия ничего не меняет
		t.Fatal("connected to a closed port")
	}
	if res, detail := (&runner{}).classify(err); res != ResultReset || detail != "refused" {
		t.Fatalf("%v: %s %s, want reset refused", err, res, detail)
	}
}
