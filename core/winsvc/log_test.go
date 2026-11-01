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
	l, err := OpenLog(dir, 200, 2, week, &echo)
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
	// 20 строк, двустрочная ошибка и первая строка — режим журнала.
	if strings.Count(echo.String(), "\n") != 23 {
		t.Errorf("echo has %d lines, want 23", strings.Count(echo.String(), "\n"))
	}
}

// week — срок хранения тестов ротации: журнал на диске.
var week = LogRetention{Days: 7, From: "the test"}

// TestLogLimits — неверные пределы — ошибка, а не журнал без предела.
func TestLogLimits(t *testing.T) {
	if _, err := OpenLog(t.TempDir(), 0, 1, week, nil); err == nil {
		t.Error("zero size accepted")
	}
	if _, err := OpenLog(t.TempDir(), 10, -1, week, nil); err == nil {
		t.Error("negative keep accepted")
	}
	if _, err := OpenLog(filepath.Join(t.TempDir(), "missing"), 10, 1, week, nil); err == nil {
		t.Error("missing dir accepted")
	}
	if _, err := OpenLog(t.TempDir(), 10, 1, LogRetention{Days: 5}, nil); err == nil {
		t.Error("retention of 5 days accepted")
	}
}

// TestLogLines — log.read: прежние файлы, затем текущий, старые первыми; сверх предела — последние строки и строка о
// том, сколько не вошло.
func TestLogLines(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLog(dir, 200, 2, week, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 9; i++ {
		l.Log("info", "line "+string(rune('a'+i))+strings.Repeat(".", 30))
	}
	all, err := l.Lines(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 || !strings.Contains(all[len(all)-1], "line i") {
		t.Fatalf("lines %q", all)
	}
	// Строки «line a» … «line i» — по порядку записи, через все файлы.
	prev := ""
	for _, line := range all {
		if i := strings.Index(line, "line "); i >= 0 {
			if cur := line[i : i+6]; cur < prev {
				t.Fatalf("not oldest first: %q", all)
			} else {
				prev = cur
			}
		}
	}
	tail, err := l.Lines(120)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tail[0], "... ") || !strings.Contains(tail[0], "older line(s)") || !strings.Contains(tail[len(tail)-1], "line i") {
		t.Fatalf("tail %q", tail)
	}
}

// TestLogRetentionMemory — «Не хранить» (0, по умолчанию): файлов нет (прежние удаляются при запуске), строки этого
// запуска — в памяти до LogMemoryBytes, их отдаёт log.read; первая строка — откуда взят срок.
func TestLogRetentionMemory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, LogFileName+".1"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := OpenLog(dir, 1<<10, 2, LogRetention{Days: 0, From: "no setting yet, the default"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 3000; i++ {
		l.Log("info", strings.Repeat("y", 100))
	}
	l.Log("info", "last line")
	if names, _ := filepath.Glob(filepath.Join(dir, LogFileName+"*")); len(names) != 0 {
		t.Fatalf("files on disk with log_retention_days=0: %v", names)
	}
	lines, err := l.Lines(LogReadMax)
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, s := range lines {
		size += len(s) + 1
	}
	if size > LogMemoryBytes || !strings.HasSuffix(lines[len(lines)-1], "last line") {
		t.Fatalf("memory lines: %d bytes, last %q", size, lines[len(lines)-1])
	}
	// Первая строка (режим журнала) вытеснена: буфер держит последние строки. Режим виден в echo — проверка ниже.
	var echo bytes.Buffer
	l2, err := OpenLog(t.TempDir(), 1<<10, 2, LogRetention{Days: 0, From: "no setting yet, the default"}, &echo)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(echo.String(), "service log is kept in memory only, not on disk (log_retention_days=0 from no setting yet, the default)") {
		t.Errorf("first line: %q", echo.String())
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestLogRetentionSwitch — смена срока: «Не хранить» → 7 дней — строки памяти в новом файле; 7 → «Не хранить» — файлы
// удаляются, строки остаются в памяти; тот же срок — ничего не меняется; неверный — ошибка.
func TestLogRetentionSwitch(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLog(dir, 1<<20, 2, LogRetention{Days: 0, From: "the test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Log("info", "in memory")
	if changed, err := l.SetRetention(7); err != nil || !changed {
		t.Fatalf("0 -> 7: %t %v", changed, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, LogFileName))
	if err != nil || !strings.Contains(string(b), "in memory") || !strings.Contains(string(b), "kept on disk again for 7 day(s)") {
		t.Fatalf("file after 0 -> 7: %q %v", b, err)
	}
	if changed, err := l.SetRetention(7); err != nil || changed {
		t.Fatalf("7 -> 7: %t %v", changed, err)
	}
	if _, err := l.SetRetention(2); err == nil {
		t.Fatal("2 days accepted")
	}
	l.Log("info", "on disk")
	if changed, err := l.SetRetention(0); err != nil || !changed {
		t.Fatalf("7 -> 0: %t %v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(dir, LogFileName)); !os.IsNotExist(err) {
		t.Fatalf("service.log after 7 -> 0: %v", err)
	}
	lines, err := l.Lines(LogReadMax)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "on disk") || !strings.Contains(text, "not kept on disk any more (log_retention_days=0): 1 file(s) removed") {
		t.Fatalf("memory after 7 -> 0: %s", text)
	}
	if l.Retention() != 0 {
		t.Fatalf("retention %d", l.Retention())
	}
}

// TestLogRetentionPrune — строки старше срока удаляются при запуске (с продолжениями многострочной записи), прежний
// файл, весь старше срока, — целиком; затем раз в час при записи. Удалённое — строкой журнала.
func TestLogRetentionPrune(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	old := now.Add(-5 * 24 * time.Hour).Format(logTime)
	fresh := now.Add(-time.Hour).Format(logTime)
	if err := os.WriteFile(filepath.Join(dir, LogFileName+".1"), []byte(old+" info  very old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cur := old + " error old panic\n    stack\n" + fresh + " info  fresh\n"
	if err := os.WriteFile(filepath.Join(dir, LogFileName), []byte(cur), 0o600); err != nil {
		t.Fatal(err)
	}
	// Время журнала задаётся до открытия: срок применяется в OpenLog.
	l := &FileLog{dir: dir, max: 1 << 20, keep: 2, now: func() time.Time { return now }, days: 3}
	if err := l.open(); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.pruneLocked()
	l.mu.Unlock()
	defer l.Close()
	if _, err := os.Stat(filepath.Join(dir, LogFileName+".1")); !os.IsNotExist(err) {
		t.Fatalf("old file is kept: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, LogFileName))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if strings.Contains(text, "old panic") || strings.Contains(text, "stack") || !strings.Contains(text, "fresh") ||
		!strings.Contains(text, "3 line(s) older than 3 day(s) removed, 1 old file(s) removed") {
		t.Fatalf("after prune: %q", text)
	}
	// Запись продолжается в тот же файл после замены.
	l.Log("info", "after prune")
	if b, _ := os.ReadFile(filepath.Join(dir, LogFileName)); !strings.Contains(string(b), "after prune") {
		t.Fatalf("no write after prune: %q", b)
	}
	// Через час при записи — снова: строка «fresh» к этому времени старше срока.
	now = now.Add(3 * 24 * time.Hour)
	l.Log("info", "later")
	if b, _ := os.ReadFile(filepath.Join(dir, LogFileName)); strings.Contains(string(b), " fresh\n") {
		t.Fatalf("hourly prune did not run: %q", b)
	}
}
