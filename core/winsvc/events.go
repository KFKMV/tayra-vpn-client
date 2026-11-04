package winsvc

import (
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Журнал событий Windows (docs/08-windows-architecture.md, «Журнал событий Windows»): кроме service.log служба пишет в
// журнал «Приложение» источника EventSource запуск, остановку и критичные сбои — то, что администратор компьютера и
// поддержка видят в «Просмотре событий» без доступа к ProgramData\Tayra. Источник регистрирует установщик (команда
// tayra-service.exe install, eventlog_windows.go) и удаляет удаление программы (uninstall). Текст — без параметров
// серверов (redact.Line), как в service.log.

// EventSource — имя источника в журнале «Приложение».
const EventSource = "Tayra VPN"

// Номера событий (сообщения EventCreate.exe: номера 1…1000 показываются текстом события как есть).
const (
	EventServiceStarted  = 1   // служба запущена (сведения)
	EventServiceStopped  = 2   // служба остановлена (сведения)
	EventUpdateStarted   = 3   // запущен установщик обновления (сведения)
	EventStartFailed     = 100 // служба не стартовала (ошибка)
	EventPanic           = 101 // паника в службе (ошибка)
	EventKillSwitchError = 102 // WFP не открылся: подключение без утечек невозможно (ошибка)
	EventSignatureError  = 103 // своя подпись не проверилась в подписанной сборке (ошибка)
	EventStopFailed      = 104 // остановка с ошибкой (предупреждение)
)

// EventSink — запись в журнал событий Windows. Реализация — eventlog_windows.go; в тестах — подделка.
type EventSink interface {
	Info(id uint32, msg string) error
	Warning(id uint32, msg string) error
	Error(id uint32, msg string) error
}

// EventLog — журнал событий службы: сбой самой записи — строка service.log (log может быть nil до его открытия: тогда
// сообщить больше некуда, кроме кода выхода службы для SCM).
type EventLog struct {
	Sink EventSink
	Log  engine.Logger
}

// Info, Warning, Error — событие с номером id; текст проходит redact.Line.
func (e EventLog) Info(id uint32, msg string) {
	e.write(func(s EventSink, id uint32, m string) error { return s.Info(id, m) }, id, msg)
}

func (e EventLog) Warning(id uint32, msg string) {
	e.write(func(s EventSink, id uint32, m string) error { return s.Warning(id, m) }, id, msg)
}

func (e EventLog) Error(id uint32, msg string) {
	e.write(func(s EventSink, id uint32, m string) error { return s.Error(id, m) }, id, msg)
}

func (e EventLog) write(f func(EventSink, uint32, string) error, id uint32, msg string) {
	if e.Sink == nil {
		if e.Log != nil {
			e.Log.Log(engine.LevelWarn, "windows event log is not open, event "+redact.Line(msg)+" is only here")
		}
		return
	}
	if err := f(e.Sink, id, redact.Line(msg)); err != nil && e.Log != nil {
		e.Log.Log(engine.LevelWarn, "windows event log: event "+redact.Line(msg)+" is not written: "+redact.Line(err.Error()))
	}
}
