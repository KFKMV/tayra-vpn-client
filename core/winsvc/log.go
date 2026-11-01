package winsvc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LogFileName — текущий файл журнала службы в Config.LogDir; прежние — LogFileName.1 … LogFileName.N (N = LogKeep).
const LogFileName = "service.log"

// FileLog — журнал службы (engine.Logger): строки «время уровень сообщение» в log\service.log с ротацией по размеру.
// Свои строки службы параметров серверов не содержат; строки движков (W1) приходят уже через redact.Line, как на
// Android. Сбой записи не теряется молча: строка уходит в echo (stderr в режиме --console), а следующая удачная запись
// в файл начинается со счёта потерянных строк.
type FileLog struct {
	mu   sync.Mutex
	dir  string
	max  int64
	keep int
	echo io.Writer
	now  func() time.Time

	f    *os.File
	size int64
	lost int
}

// OpenLog — журнал в папке dir (папка уже есть, с ACL папки данных). echo — копия каждой строки (nil — нет).
func OpenLog(dir string, maxBytes int64, keep int, echo io.Writer) (*FileLog, error) {
	if maxBytes <= 0 || keep < 0 {
		return nil, fmt.Errorf("log limits: %d bytes, %d files", maxBytes, keep)
	}
	l := &FileLog{dir: dir, max: maxBytes, keep: keep, echo: echo, now: time.Now}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *FileLog) path(i int) string {
	if i == 0 {
		return filepath.Join(l.dir, LogFileName)
	}
	return filepath.Join(l.dir, fmt.Sprintf("%s.%d", LogFileName, i))
}

func (l *FileLog) open() error {
	f, err := os.OpenFile(l.path(0), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open service log: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("stat service log: %w", err), f.Close())
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Log — строка журнала (engine.Logger). Многострочное сообщение (стек паники) — с отступом у продолжений.
func (l *FileLog) Log(level, message string) {
	line := fmt.Sprintf("%s %-5s %s\n", l.now().UTC().Format("2006-01-02T15:04:05.000Z"), level,
		strings.ReplaceAll(strings.TrimRight(message, "\n"), "\n", "\n    "))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.echo != nil {
		io.WriteString(l.echo, line) //nolint:errcheck // копия в терминал (--console): о её сбое сообщить некуда, строка файла не теряется
	}
	if l.f == nil {
		l.lost++
		return
	}
	if l.size > 0 && l.size+int64(len(line)) > l.max {
		l.rotate()
	}
	if l.lost > 0 {
		note := fmt.Sprintf("%s warn  service log: %d line(s) were not written (see the previous errors)\n",
			l.now().UTC().Format("2006-01-02T15:04:05.000Z"), l.lost)
		if n, err := l.f.WriteString(note); err == nil {
			l.size += int64(n)
			l.lost = 0
		}
	}
	n, err := l.f.WriteString(line)
	l.size += int64(n)
	if err != nil {
		l.lost++
		l.fail(fmt.Sprintf("service log: write failed: %v", err))
	}
}

// rotate — service.log → .1, .1 → .2 …, самый старый удаляется. Не вышло (файл открыт другим процессом) — запись
// продолжается в текущий файл сверх предела, причина — в журнале (и echo); ротация повторится на следующей строке.
func (l *FileLog) rotate() {
	if err := l.f.Close(); err != nil {
		l.fail(fmt.Sprintf("service log: close before rotation: %v", err))
	}
	l.f = nil
	var errs []error
	if l.keep == 0 {
		if err := os.Remove(l.path(0)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	} else {
		if err := os.Remove(l.path(l.keep)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		for i := l.keep - 1; i >= 0; i-- {
			if err := os.Rename(l.path(i), l.path(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if err := l.open(); err != nil {
		l.lost++
		l.fail(err.Error())
		return
	}
	if len(errs) > 0 {
		msg := fmt.Sprintf("%s warn  service log: rotation incomplete, writing past the limit: %v\n",
			l.now().UTC().Format("2006-01-02T15:04:05.000Z"), errors.Join(errs...))
		n, err := l.f.WriteString(msg)
		l.size += int64(n)
		if err != nil {
			l.lost++
		}
	}
}

// fail — сбой самого журнала: сообщить больше некуда, кроме echo (stderr в --console) и счёта lost в файле.
func (l *FileLog) fail(msg string) {
	if l.echo != nil {
		io.WriteString(l.echo, msg+"\n") //nolint:errcheck // см. Log: о сбое копии в терминал сообщить некуда
	}
}

// Close — закрыть файл журнала.
func (l *FileLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	if err != nil {
		return fmt.Errorf("close service log: %w", err)
	}
	return nil
}
