//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Коды выхода службы для SCM (service-specific): причина — в журнале службы и в журнале событий Windows «Приложение»
// (источник TayraVpn), если до журнала службы дело не дошло.
const (
	ExitStartFailed = 1
	ExitPanic       = 2
)

// ServiceDataDir — C:\ProgramData\Tayra (FOLDERID_ProgramData, а не переменная среды: её подменить проще).
func ServiceDataDir() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData folder: %w", err)
	}
	return filepath.Join(pd, "Tayra"), nil
}

// ConsoleDataDir — папка данных режима --console: %LOCALAPPDATA%\TayraServiceConsole учётной записи разработчика (ей
// нельзя писать в ProgramData\Tayra: там пишут только SYSTEM и служба). Путь — в журнале при запуске.
func ConsoleDataDir() (string, error) {
	la, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", fmt.Errorf("LocalAppData folder: %w", err)
	}
	return filepath.Join(la, "TayraServiceConsole"), nil
}

// running — запущенная служба: журнал, сервер протокола и каналы.
type running struct {
	log   *FileLog
	pipes *Pipes
}

// start — папка данных с ACL, журнал (значения по умолчанию — первыми строками), сервер протокола, каналы.
func start(cfg Config, sddl string, echo io.Writer) (*running, error) {
	if err := EnsureDataDir(cfg.DataDir, sddl, "state", "log"); err != nil {
		return nil, err
	}
	l, err := OpenLog(cfg.LogDir(), cfg.LogMaxBytes, cfg.LogKeep, echo)
	if err != nil {
		return nil, err
	}
	for _, line := range cfg.LogLines() {
		l.Log(engine.LevelInfo, line)
	}
	srv, err := NewServer(ServerOptions{Log: l, Build: Build, Signed: false, HelloTimeout: cfg.HelloTimeout})
	if err != nil {
		return nil, errors.Join(err, l.Close())
	}
	status := func() any { return srv.Status() }
	policy := ClientPolicy{Image: cfg.ClientImage}
	p, err := ListenPipes(srv, DefaultPipes, l, policy.Check, status)
	if err != nil {
		l.Log(engine.LevelError, "ipc: "+err.Error())
		return nil, errors.Join(err, l.Close())
	}
	l.Log(engine.LevelInfo, "service started")
	return &running{log: l, pipes: p}, nil
}

func (r *running) stop(reason string) error {
	r.log.Log(engine.LevelInfo, "service stopping: "+reason)
	err := r.pipes.Close()
	if err != nil {
		r.log.Log(engine.LevelWarn, "ipc close: "+err.Error())
	}
	r.log.Log(engine.LevelInfo, "service stopped")
	return errors.Join(err, r.log.Close())
}

// RunService — служба под SCM (svc.Run).
func RunService() error {
	return svc.Run(ServiceName, &handler{})
}

type handler struct{}

// Execute — обработчик SCM: Stop и Shutdown останавливают службу; PowerEvent и SessionChange в W0 — только строка
// журнала (переподключение после сна и смена пользователя — W1–W2).
func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (specific bool, code uint32) {
	s <- svc.Status{State: svc.StartPending}
	exe, err := os.Executable()
	var dir string
	if err == nil {
		dir, err = ServiceDataDir()
	}
	if err != nil {
		reportEvent(fmt.Sprintf("start failed: %v", err))
		return true, ExitStartFailed
	}
	cfg := Defaults(dir, exe, false)
	run, err := start(cfg, DataDirSDDL(ServiceSID(ServiceName)), nil)
	if err != nil {
		reportEvent(fmt.Sprintf("start failed: %v", err))
		return true, ExitStartFailed
	}
	defer func() {
		if p := recover(); p != nil {
			msg := fmt.Sprintf("panic in the service control loop: %s\n%s", redact.Line(fmt.Sprint(p)), redact.Line(string(debug.Stack())))
			run.log.Log(engine.LevelError, msg)
			reportEvent(msg)
			if err := run.stop("panic"); err != nil {
				reportEvent("stop after panic: " + err.Error())
			}
			specific, code = true, ExitPanic
		}
	}()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent | svc.AcceptSessionChange}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			s <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			reason := "stop"
			if c.Cmd == svc.Shutdown {
				reason = "shutdown"
			}
			if err := run.stop(reason); err != nil {
				reportEvent("stop: " + err.Error())
			}
			return false, 0
		case svc.PowerEvent:
			run.log.Log(engine.LevelInfo, "power event: "+powerEventName(c.EventType))
		case svc.SessionChange:
			run.log.Log(engine.LevelInfo, "session change: "+sessionChangeText(c))
		default:
			run.log.Log(engine.LevelWarn, fmt.Sprintf("unexpected control request %d", c.Cmd))
		}
	}
	// Канал SCM закрылся без Stop: так не бывает при обычной работе svc.Run — остановка со строкой журнала.
	if err := run.stop("control channel closed"); err != nil {
		reportEvent("stop: " + err.Error())
	}
	return false, 0
}

// RunConsole — режим --console: та же служба в терминале (отладка), журнал ещё и в stderr, папка данных —
// ConsoleDataDir с ACL «SYSTEM и этот пользователь». Остановка — Ctrl+C. Интерфейс к ней не подключится:
// он проверяет, что сервер канала — служба TayraVpn из SCM (vpn_service_spoofed), так и задумано; клиентом в этом
// режиме служат тесты и отладочные инструменты.
func RunConsole() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("executable: %w", err)
	}
	dir, err := ConsoleDataDir()
	if err != nil {
		return err
	}
	self, err := processUser()
	if err != nil {
		return err
	}
	run, err := start(Defaults(dir, exe, true), ConsoleDataDirSDDL(self.String()), os.Stderr)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	<-ctx.Done()
	return run.stop("ctrl+c")
}

// reportEvent — сбой до журнала службы или вне его: журнал событий Windows «Приложение», источник TayraVpn
// (регистрацию источника делает установщик, W4; без неё событие видно с пометкой «описание не найдено», текст — в
// данных события). Не открылся и он — сообщить больше некуда, кроме кода выхода службы для SCM.
func reportEvent(msg string) {
	el, err := eventlog.Open(ServiceName)
	if err != nil {
		return
	}
	defer el.Close()              //nolint:errcheck // журнал событий только пишется; ошибка закрытия ничего не меняет
	el.Error(1, redact.Line(msg)) //nolint:errcheck // это и есть последний путь сообщить о сбое: дальше — код выхода
}

// События питания (WM_POWERBROADCAST, winuser.h): их нет в golang.org/x/sys/windows.
const (
	pbtAPMSUSPEND           = 0x4
	pbtAPMRESUMESUSPEND     = 0x7
	pbtAPMPOWERSTATUSCHANGE = 0xA
	pbtAPMRESUMEAUTOMATIC   = 0x12
	pbtPOWERSETTINGCHANGE   = 0x8013
)

func powerEventName(t uint32) string {
	switch t {
	case pbtAPMSUSPEND:
		return "suspend"
	case pbtAPMRESUMESUSPEND:
		return "resume (user)"
	case pbtAPMRESUMEAUTOMATIC:
		return "resume (automatic)"
	case pbtAPMPOWERSTATUSCHANGE:
		return "power status change"
	case pbtPOWERSETTINGCHANGE:
		return "power setting change"
	}
	return fmt.Sprintf("event 0x%x", t)
}

func sessionChangeText(c svc.ChangeRequest) string {
	names := map[uint32]string{windows.WTS_CONSOLE_CONNECT: "console connect", windows.WTS_CONSOLE_DISCONNECT: "console disconnect",
		windows.WTS_REMOTE_CONNECT: "remote connect", windows.WTS_REMOTE_DISCONNECT: "remote disconnect",
		windows.WTS_SESSION_LOGON: "logon", windows.WTS_SESSION_LOGOFF: "logoff", windows.WTS_SESSION_LOCK: "lock",
		windows.WTS_SESSION_UNLOCK: "unlock", windows.WTS_SESSION_REMOTE_CONTROL: "remote control",
		windows.WTS_SESSION_CREATE: "create", windows.WTS_SESSION_TERMINATE: "terminate"}
	name, ok := names[c.EventType]
	if !ok {
		name = fmt.Sprintf("event %d", c.EventType)
	}
	// Номер сессии (EventData → WTSSESSION_NOTIFICATION) не читается: svc передаёт запрос в канал и сразу отвечает SCM,
	// и к моменту чтения здесь память события уже может быть освобождена. Сессии службе нужны в W1–W2 — она спросит их
	// сама (WTSEnumerateSessions).
	return name
}
