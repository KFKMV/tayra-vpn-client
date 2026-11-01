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

// LogMemoryBytes — буфер строк текущего запуска службы в памяти (до 256 КиБ, как у службы Android): при «Не хранить»
// (log_retention_days=0) журнал службы — только он; при сроке в днях он же переходит в файл, когда «Не хранить»
// сменяют сроком, и остаётся в памяти, когда срок сменяют на «Не хранить» (docs/07, «Служба Windows»).
const LogMemoryBytes = 256 << 10

// logTime — формат времени строки журнала; по нему же срок хранения находит возраст строки.
const logTime = "2006-01-02T15:04:05.000Z"

// logPruneEvery — как часто при записи журнал проверяет срок хранения (как у службы Android: раз в час), кроме
// проверок при запуске, ротации и смене срока.
const logPruneEvery = time.Hour

// LogRetention — срок хранения журнала службы и откуда он взят (для строки журнала при запуске).
type LogRetention struct {
	// Days — log_retention_days: 0 — «Не хранить» (только память), иначе — дней на диске.
	Days int
	// From — откуда значение: «the saved setting», «no setting yet, the default», причина отказа записи.
	From string
}

// FileLog — журнал службы (engine.Logger): строки «время уровень сообщение» в log\service.log с ротацией по размеру и
// сроком хранения log_retention_days (как у службы Android): 0 — на диск не пишется, строки текущего запуска — в памяти
// (LogMemoryBytes); N дней — файлы, строки старше N дней удаляются при запуске, ротации, смене срока и раз в час. Свои
// строки службы параметров серверов не содержат; строки движков (W1) приходят уже через redact.Line, как на Android.
// Сбой записи не теряется молча: строка уходит в echo (stderr в режиме --console) и остаётся в памяти, а следующая
// удачная запись в файл начинается со счёта потерянных строк.
type FileLog struct {
	mu   sync.Mutex
	dir  string
	max  int64
	keep int
	echo io.Writer
	now  func() time.Time

	days      int
	lastPrune time.Time
	mem       []string
	memBytes  int

	f    *os.File
	size int64
	lost int
}

// OpenLog — журнал в папке dir (папка уже есть, с ACL папки данных) со сроком хранения r. echo — копия каждой строки
// (nil — нет). Первая строка — режим журнала и откуда взят срок.
func OpenLog(dir string, maxBytes int64, keep int, r LogRetention, echo io.Writer) (*FileLog, error) {
	if maxBytes <= 0 || keep < 0 {
		return nil, fmt.Errorf("log limits: %d bytes, %d files", maxBytes, keep)
	}
	if !ValidLogRetention(r.Days) {
		return nil, fmt.Errorf("log retention %d day(s): not one of %v", r.Days, LogRetentionChoices)
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("service log folder: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("service log folder %s is not a folder", dir)
	}
	l := &FileLog{dir: dir, max: maxBytes, keep: keep, echo: echo, now: time.Now, days: r.Days}
	if r.Days == 0 {
		removed, err := l.removeFiles()
		l.mu.Lock()
		l.noteLocked("info", fmt.Sprintf("service log is kept in memory only, not on disk (log_retention_days=0 from %s); "+
			"%d old file(s) removed", r.From, removed))
		if err != nil {
			l.noteLocked("warn", "service log: old files are not removed: "+err.Error())
		}
		l.mu.Unlock()
		return l, nil
	}
	if err := l.open(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.noteLocked("info", fmt.Sprintf("service log keeps lines for %d day(s) (log_retention_days=%d from %s)", r.Days, r.Days, r.From))
	l.pruneLocked()
	l.mu.Unlock()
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
	l.mu.Lock()
	defer l.mu.Unlock()
	l.noteLocked(level, message)
	if l.days > 0 && l.now().Sub(l.lastPrune) >= logPruneEvery {
		l.pruneLocked()
	}
}

// noteLocked — строка в память, echo и (со сроком в днях) в файл. Под l.mu.
func (l *FileLog) noteLocked(level, message string) {
	line := fmt.Sprintf("%s %-5s %s\n", l.now().UTC().Format(logTime), level,
		strings.ReplaceAll(strings.TrimRight(message, "\n"), "\n", "\n    "))
	if l.echo != nil {
		io.WriteString(l.echo, line) //nolint:errcheck // копия в терминал (--console): о её сбое сообщить некуда, строка файла не теряется
	}
	l.remember(line)
	if l.days == 0 {
		return
	}
	if l.f == nil {
		l.lost++
		return
	}
	if l.size > 0 && l.size+int64(len(line)) > l.max {
		l.rotate()
		if l.f == nil {
			l.lost++
			return
		}
	}
	if l.lost > 0 {
		note := fmt.Sprintf("%s warn  service log: %d line(s) were not written (see the previous errors)\n",
			l.now().UTC().Format(logTime), l.lost)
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

// remember — строка в буфер памяти текущего запуска: сверх LogMemoryBytes уходят самые старые.
func (l *FileLog) remember(line string) {
	l.mem = append(l.mem, line)
	l.memBytes += len(line)
	drop := 0
	for l.memBytes > LogMemoryBytes && drop < len(l.mem)-1 {
		l.memBytes -= len(l.mem[drop])
		drop++
	}
	if drop > 0 {
		l.mem = append([]string(nil), l.mem[drop:]...)
	}
}

// rotate — service.log → .1, .1 → .2 …, самый старый удаляется; затем — срок хранения. Не вышло (файл открыт другим
// процессом) — запись продолжается в текущий файл сверх предела, причина — в журнале (и echo); ротация повторится на
// следующей строке.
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
			l.now().UTC().Format(logTime), errors.Join(errs...))
		n, err := l.f.WriteString(msg)
		l.size += int64(n)
		if err != nil {
			l.lost++
		}
	}
	l.pruneLocked()
}

// pruneLocked — срок хранения: из файлов service.log* удаляются строки старше l.days дней (продолжения многострочной
// записи — вместе с ней); прежний файл, в котором ничего не осталось, удаляется целиком. Удалённое — строкой журнала
// «N line(s) older than D day(s) removed», как у службы Android; сбой — строкой с причиной. Под l.mu.
func (l *FileLog) pruneLocked() {
	if l.days == 0 {
		return
	}
	now := l.now()
	l.lastPrune = now
	cutoff := now.Add(-time.Duration(l.days) * 24 * time.Hour)
	removed, files := 0, 0
	var errs []error
	for i := l.keep; i >= 0; i-- {
		n, gone, err := l.pruneFile(i, cutoff)
		removed += n
		if gone {
			files++
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if removed > 0 || files > 0 {
		l.noteLocked("info", fmt.Sprintf("service log: %d line(s) older than %d day(s) removed, %d old file(s) removed "+
			"(log_retention_days)", removed, l.days, files))
	}
	if len(errs) > 0 {
		l.noteLocked("warn", "service log: retention not applied: "+errors.Join(errs...).Error())
	}
}

// pruneFile — строки старше cutoff из файла i. Текущий файл (i = 0) закрывается на время замены и открывается снова.
// gone — прежний файл удалён целиком.
func (l *FileLog) pruneFile(i int, cutoff time.Time) (removed int, gone bool, err error) {
	p := l.path(i)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read %s: %w", filepath.Base(p), err)
	}
	kept, removed := keepSince(string(b), cutoff)
	if removed == 0 {
		return 0, false, nil
	}
	if i > 0 && kept == "" {
		if err := os.Remove(p); err != nil {
			return 0, false, fmt.Errorf("remove %s: %w", filepath.Base(p), err)
		}
		return removed, true, nil
	}
	if i == 0 && l.f != nil {
		if err := l.f.Close(); err != nil {
			l.fail(fmt.Sprintf("service log: close before retention: %v", err))
		}
		l.f = nil
		defer func() {
			if oerr := l.open(); oerr != nil {
				l.lost++
				l.fail(oerr.Error())
				err = errors.Join(err, oerr)
			}
		}()
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(kept), 0o600); err != nil {
		return 0, false, fmt.Errorf("write %s: %w", filepath.Base(tmp), err)
	}
	if err := os.Rename(tmp, p); err != nil {
		return 0, false, errors.Join(fmt.Errorf("replace %s: %w", filepath.Base(p), err), os.Remove(tmp))
	}
	return removed, false, nil
}

// keepSince — записи журнала text не старше cutoff и сколько строк удалено. Запись — строка со временем и её
// продолжения (с отступом); строка без времени в начале (испорчена) остаётся, как и продолжения после неё.
func keepSince(text string, cutoff time.Time) (string, int) {
	var out strings.Builder
	removed := 0
	drop := false
	for _, line := range strings.SplitAfter(text, "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "    ") {
			drop = false
			if len(line) >= len(logTime) {
				if ts, err := time.Parse(logTime, line[:len(logTime)]); err == nil && ts.Before(cutoff) {
					drop = true
				}
			}
		}
		if drop {
			removed++
			continue
		}
		out.WriteString(line)
	}
	return out.String(), removed
}

// removeFiles — удалить файлы журнала (service.log и прежние): «Не хранить». Ответ — сколько удалено.
func (l *FileLog) removeFiles() (int, error) {
	n := 0
	var errs []error
	for i := 0; i <= l.keep; i++ {
		err := os.Remove(l.path(i))
		switch {
		case err == nil:
			n++
		case !errors.Is(err, os.ErrNotExist):
			errs = append(errs, err)
		}
	}
	return n, errors.Join(errs...)
}

// SetRetention — новый срок хранения (log.retention): 0 — файлы удаляются, строки этого запуска остаются в памяти;
// срок вместо «Не хранить» — строки памяти записываются в новый файл; другой срок — сразу проверка срока. Тот же срок —
// ничего не меняется (false). Неверное значение — ошибка.
func (l *FileLog) SetRetention(days int) (bool, error) {
	if !ValidLogRetention(days) {
		return false, fmt.Errorf("log retention %d day(s): not one of %v", days, LogRetentionChoices)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.days
	if prev == days {
		return false, nil
	}
	switch {
	case days == 0:
		var cerr error
		if l.f != nil {
			cerr = l.f.Close()
			l.f = nil
		}
		l.days, l.lost = 0, 0
		removed, err := l.removeFiles()
		l.noteLocked("info", fmt.Sprintf("service log is not kept on disk any more (log_retention_days=0): %d file(s) "+
			"removed, %d line(s) of this run stay in memory", removed, len(l.mem)))
		if err = errors.Join(cerr, err); err != nil {
			l.noteLocked("warn", "service log: files are not removed: "+err.Error())
		}
	case prev == 0:
		lines := len(l.mem)
		if err := l.open(); err != nil {
			l.noteLocked("error", fmt.Sprintf("service log is not kept on disk for %d day(s): %v; it stays in memory", days, err))
			return false, err
		}
		l.days = days
		for _, line := range l.mem {
			n, err := l.f.WriteString(line)
			l.size += int64(n)
			if err != nil {
				l.lost++
			}
		}
		l.noteLocked("info", fmt.Sprintf("service log is kept on disk again for %d day(s) (log_retention_days=%d): "+
			"%d line(s) of this run written", days, days, lines))
		l.pruneLocked()
	default:
		l.days = days
		l.noteLocked("info", fmt.Sprintf("service log keeps lines for %d day(s) now (log_retention_days=%d, was %d)", days, days, prev))
		l.pruneLocked()
	}
	return true, nil
}

// Retention — срок хранения, который журнал применяет сейчас.
func (l *FileLog) Retention() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.days
}

// fail — сбой самого журнала: сообщить больше некуда, кроме echo (stderr в --console) и счёта lost в файле.
func (l *FileLog) fail(msg string) {
	if l.echo != nil {
		io.WriteString(l.echo, msg+"\n") //nolint:errcheck // см. Log: о сбое копии в терминал сообщить некуда
	}
}

// Lines — строки журнала для выгрузки в поддержку (log.read). Со сроком в днях — прежние файлы (service.log.N … .1),
// затем текущий; при «Не хранить» — строки этого запуска из памяти. Старые первыми; продолжения многострочных записей —
// отдельными строками. Больше maxBytes — только последние строки, первой — сколько не вошло. Под тем же замком, что
// запись: ротация посреди чтения не теряет и не повторяет строки. Параметров серверов в журнале нет (см. FileLog).
func (l *FileLog) Lines(maxBytes int) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var all []string
	add := func(text string) {
		for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			if line != "" {
				all = append(all, line)
			}
		}
	}
	if l.days == 0 {
		add(strings.Join(l.mem, ""))
	} else {
		for i := l.keep; i >= 0; i-- {
			b, err := os.ReadFile(l.path(i))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("read service log %s: %w", filepath.Base(l.path(i)), err)
			}
			add(string(b))
		}
	}
	size, from := 0, len(all)
	for from > 0 && size+len(all[from-1])+1 <= maxBytes {
		from--
		size += len(all[from]) + 1
	}
	if from == 0 {
		return all, nil
	}
	return append([]string{fmt.Sprintf("... %d older line(s) of the service log are not included (limit %d bytes)", from, maxBytes)},
		all[from:]...), nil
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
