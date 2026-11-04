//go:build windows

package winsvc

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"
)

// eventSourceKey — раздел источника в реестре (тот же, что у golang.org/x/sys/windows/svc/eventlog.Install).
const eventSourceKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application\` + EventSource

// eventMessageFile — файл сообщений источника: EventCreate.exe Windows (как eventlog.InstallAsEventCreate). Он не
// запускается: Просмотр событий берёт из него шаблон «%1» для номеров 1…1000, и текст события виден целиком. Своего
// файла сообщений (ресурса MESSAGETABLE) у службы нет.
const eventMessageFile = `%SystemRoot%\System32\EventCreate.exe`

// RegisterEventSource — источник EventSource в журнале «Приложение» (команда install): значения пишутся каждый раз,
// так что установка поверх (обновление) ничего не ломает.
func RegisterEventSource() error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, eventSourceKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("event log source %q: %w", EventSource, err)
	}
	defer k.Close() //nolint:errcheck // раздел только записан; ошибка закрытия ничего не меняет
	if err := k.SetExpandStringValue("EventMessageFile", eventMessageFile); err != nil {
		return fmt.Errorf("event log source %q: EventMessageFile: %w", EventSource, err)
	}
	if err := k.SetDWordValue("TypesSupported", eventlog.Error|eventlog.Warning|eventlog.Info); err != nil {
		return fmt.Errorf("event log source %q: TypesSupported: %w", EventSource, err)
	}
	if err := k.SetDWordValue("CustomSource", 1); err != nil {
		return fmt.Errorf("event log source %q: CustomSource: %w", EventSource, err)
	}
	return nil
}

// RemoveEventSource — удалить источник (uninstall). Его нет — не ошибка: удаление повторяют.
func RemoveEventSource() (bool, error) {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, eventSourceKey)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("event log source %q: %w", EventSource, err)
	}
	return true, nil
}

// winEventSink — EventSink: каждое событие — eventlog.Open, запись, Close (событий мало, держать дескриптор незачем).
type winEventSink struct{}

func (winEventSink) Info(id uint32, msg string) error {
	return writeEvent(func(l *eventlog.Log) error { return l.Info(id, msg) })
}

func (winEventSink) Warning(id uint32, msg string) error {
	return writeEvent(func(l *eventlog.Log) error { return l.Warning(id, msg) })
}

func (winEventSink) Error(id uint32, msg string) error {
	return writeEvent(func(l *eventlog.Log) error { return l.Error(id, msg) })
}

func writeEvent(f func(*eventlog.Log) error) error {
	l, err := eventlog.Open(EventSource)
	if err != nil {
		return err
	}
	return errors.Join(f(l), l.Close())
}
