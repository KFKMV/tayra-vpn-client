//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
	"github.com/kfkmv/android-vpn-client/core/winnet"
	"github.com/kfkmv/android-vpn-client/core/winsvc/firewall"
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

// running — запущенная служба: журнал, автомат VPN, туннель с kill switch, сервер протокола и каналы.
type running struct {
	log     *FileLog
	pipes   *Pipes
	machine *service.Machine
	run     *runner
	stopNet func()
}

// start — папка данных с ACL, журнал (значения по умолчанию — первыми строками), монитор сети, kill switch, автомат VPN,
// сервер протокола, каналы; затем сверка kill switch от прошлого запуска (service.Machine.Restore).
func start(cfg Config, sddl string, echo io.Writer) (*running, error) {
	if err := EnsureDataDir(cfg.DataDir, sddl, "state", "log", "cache"); err != nil {
		return nil, err
	}
	// Срок хранения журнала — из state\ до открытия журнала: режим журнала (память или диск) известен с первой строки.
	store := dpapiStore{dir: cfg.StateDir()}
	l, err := OpenLog(cfg.LogDir(), cfg.LogMaxBytes, cfg.LogKeep, LoadLogRetention(store), echo)
	if err != nil {
		return nil, err
	}
	vcfg := service.Defaults()
	for _, line := range append(cfg.LogLines(), vcfg.LogLines()...) {
		l.Log(engine.LevelInfo, line)
	}
	// Ключи подписи стартовой ленты — из сборки; неверный ключ — функция выключена со строкой ошибки (сборка без
	// проверенной переменной START_FEED_PUBKEYS не должна выходить: её проверяет windows.yml).
	feedKeys, kerr := ParseStartFeedKeys(StartFeedPubKeys)
	if kerr != nil {
		l.Log(engine.LevelError, "start feed keys of this build are invalid, feed.start is off: "+kerr.Error())
		feedKeys = nil
	}
	l.Log(engine.LevelInfo, feedKeys.LogLine())
	owner := NewOwner(store, l)
	srv, err := NewServer(ServerOptions{Log: l, Build: Build, Signed: false, HelloTimeout: cfg.HelloTimeout, Access: owner})
	if err != nil {
		return nil, errors.Join(err, l.Close())
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("executable: %w", err), l.Close())
	}
	keys := service.NewWGKeys(store, l)
	r := &runner{log: l, keys: keys, cacheDir: cfg.CacheDir(), dns: cfg.TunnelDNS, probeURL: vcfg.ProbeURL}
	// Монитор сети и WFP не открылись — служба всё равно стартует (интерфейс видит состояние и причину), а «Подключить»
	// отказывает с кодом network_unavailable / kill_switch_failed: без них подключение без утечек невозможно.
	if r.mon, r.monErr = winnet.NewMonitor(l); r.monErr != nil {
		l.Log(engine.LevelError, "network monitor is not started (connect will fail with network_unavailable): "+redact.Line(r.monErr.Error()))
	} else {
		r.prot = winnet.NewProtector(r.mon, l)
	}
	if r.fw, r.fwErr = firewall.Open(exe); r.fwErr != nil {
		l.Log(engine.LevelError, "wfp is not opened (connect will fail with kill_switch_failed): "+redact.Line(r.fwErr.Error()))
	} else {
		l.Log(engine.LevelInfo, "kill switch: wfp session opened, service sockets matched by "+r.fw.Who)
	}
	fetch := service.Fetcher{Client: &http.Client{Timeout: service.FeedTimeout}, UserAgent: "TayraWindows/" + Build}
	m := service.New(vcfg, l, store, fetch, r, func(st service.Status) {
		if err := srv.PublishStatus(st); err != nil {
			l.Log(engine.LevelError, "events: "+err.Error())
		}
	})
	srv.SetVPN(m.Status)
	owner.WatchKillSwitch(func() string { return m.Status().KillSwitch })
	registerMethods(srv, methodDeps{machine: m, keys: keys, owner: owner, ids: NewDeviceIDs(store, l, machineModel), logs: l,
		store: store, feeds: feedKeys, log: l})
	go m.Run()
	stopNet := func() {}
	if r.mon != nil {
		stopNet = watchNetwork(r.mon, m)
	}
	policy := ClientPolicy{Image: cfg.ClientImage, Tool: exe}
	p, err := ListenPipes(srv, DefaultPipes, l, policy.Accept)
	if err != nil {
		l.Log(engine.LevelError, "ipc: "+err.Error())
		stopNet()
		m.Close()
		r.shutdown()
		return nil, errors.Join(err, l.Close())
	}
	if err := m.Restore(); err != nil {
		l.Log(engine.LevelError, "vpn restore: "+err.Error())
	}
	l.Log(engine.LevelInfo, "service started")
	return &running{log: l, pipes: p, machine: m, run: r, stopNet: stopNet}, nil
}

// watchNetwork — смена сети мимо туннеля → переподключение по автомату (события идут пачкой: пауза 1 с после
// последнего, затем одна проверка).
func watchNetwork(mon *winnet.Monitor, m *service.Machine) func() {
	var mu sync.Mutex
	var t *time.Timer
	cancel := mon.OnChange(func(winnet.Interface, bool) {
		mu.Lock()
		defer mu.Unlock()
		if t != nil {
			t.Stop()
		}
		t = time.AfterFunc(time.Second, func() {
			if err := m.NetworkChanged("network changed"); err != nil {
				mon.Log(engine.LevelError, "network change is not handled: "+err.Error())
			}
		})
	})
	return func() {
		cancel()
		mu.Lock()
		if t != nil {
			t.Stop()
		}
		mu.Unlock()
	}
}

func (r *running) stop(reason string) error {
	r.log.Log(engine.LevelInfo, "service stopping: "+reason)
	r.stopNet()
	err := r.pipes.Close()
	if err != nil {
		r.log.Log(engine.LevelWarn, "ipc close: "+err.Error())
	}
	r.machine.Close()
	r.run.shutdown()
	r.log.Log(engine.LevelInfo, "service stopped")
	return errors.Join(err, r.log.Close())
}

// resume — Windows проснулась: переподключение по автомату.
func (r *running) resume(what string) {
	if err := r.machine.NetworkChanged(what); err != nil {
		r.log.Log(engine.LevelError, "resume is not handled: "+err.Error())
	}
}

// RunService — служба под SCM (svc.Run).
func RunService() error {
	return svc.Run(ServiceName, &handler{})
}

type handler struct{}

// Execute — обработчик SCM: Stop и Shutdown останавливают службу (VPN не отключается: kill switch держит до возвращения
// службы, docs/08); PowerEvent — пробуждение ведёт к переподключению; SessionChange — строка журнала: VPN компьютера
// при выходе, блокировке и смене пользователя Windows продолжает работать (docs/08, «Владелец устройства и другие
// пользователи Windows»).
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
			// Пробуждение (PBT_APMRESUMEAUTOMATIC приходит всегда, PBT_APMRESUMESUSPEND — если пользователь за компьютером):
			// проверка подключения; второе событие автомат проглотит как «уже переподключается».
			if c.EventType == pbtAPMRESUMEAUTOMATIC || c.EventType == pbtAPMRESUMESUSPEND {
				run.resume("resume after sleep")
			}
		case svc.SessionChange:
			// Решение W2: VPN — для всего компьютера; выход владельца, блокировка и быстрая смена пользователя его не
			// отключают (kill switch и туннель остаются, пока владелец не нажмёт «Отключить»).
			run.log.Log(engine.LevelInfo, "session change: "+sessionChangeText(c)+"; the vpn of this computer keeps its state")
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
	// и к моменту чтения здесь память события уже может быть освобождена. Службе он и не нужен: на смену сессии она
	// ничего не меняет, а пользователя каждого клиента узнаёт из его токена (identity_windows.go).
	return name
}
