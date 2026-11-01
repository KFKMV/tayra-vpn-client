package winsvc

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLogRotation — файл больше предела сменяется: service.log → .1 → .2, старше LogKeep — удаляется; строки с
// временем и уровнем, продолжения многострочного сообщения — с отступом; копия — в echo.
func TestLogRotation(t *testing.T) {
	dir := t.TempDir()
	var echo bytes.Buffer
	l, err := OpenLog(dir, 200, 2, &echo)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) }
	for i := 0; i < 20; i++ {
		l.Log("info", strings.Repeat("x", 40))
	}
	l.Log("error", "panic\nstack line")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	names, err := filepath.Glob(filepath.Join(dir, LogFileName+"*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 3 {
		t.Fatalf("files %v, want service.log, .1, .2", names)
	}
	for _, n := range names {
		st, err := os.Stat(n)
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > 200 {
			t.Errorf("%s is %d bytes, limit 200", n, st.Size())
		}
	}
	cur, err := os.ReadFile(filepath.Join(dir, LogFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cur), "2026-10-30T12:00:00.000Z error panic\n    stack line\n") {
		t.Errorf("current file: %q", cur)
	}
	if strings.Count(echo.String(), "\n") != 22 {
		t.Errorf("echo has %d lines, want 22", strings.Count(echo.String(), "\n"))
	}
}

// TestLogLimits — неверные пределы — ошибка, а не журнал без предела.
func TestLogLimits(t *testing.T) {
	if _, err := OpenLog(t.TempDir(), 0, 1, nil); err == nil {
		t.Error("zero size accepted")
	}
	if _, err := OpenLog(t.TempDir(), 10, -1, nil); err == nil {
		t.Error("negative keep accepted")
	}
	if _, err := OpenLog(filepath.Join(t.TempDir(), "missing"), 10, 1, nil); err == nil {
		t.Error("missing dir accepted")
	}
}
