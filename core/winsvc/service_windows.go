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

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
	"github.com/kfkmv/android-vpn-client/core/winnet"
	"github.com/kfkmv/android-vpn-client/core/winsvc/firewall"
)

// Коды выхода службы для SCM (service-specific): причина — в журнале службы и в журнале событий Windows «Приложение»
// (источник EventSource, «Tayra VPN»).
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
	events  EventLog
	pipes   *Pipes
	machine *service.Machine
	updates *Updater
	run     *runner
	direct  *DirectChecker
	stopNet func()
}

// start — папка данных с ACL, журнал (значения по умолчанию — первыми строками), kill switch (WFP; при подключении после
// включения компьютера — сразу «держать»), автомат VPN, монитор сети, сервер протокола, каналы; затем сверка kill switch
// от прошлого запуска или подключение при включении компьютера (service.Machine.Restore).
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
	events := EventLog{Sink: winEventSink{}, Log: l}
	vcfg := service.Defaults()
	for _, line := range append(cfg.LogLines(), vcfg.LogLines()...) {
		l.Log(engine.LevelInfo, line)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("executable: %w", err), l.Close())
	}
	// Режим подписи (signing.go): явный переключатель сборки; в подписанной — своя подпись проверяется сразу.
	signing := NewSigning(SigningMode, exe, VerifyAuthenticode)
	if signing.OwnErr != nil {
		l.Log(engine.LevelError, signing.LogLine()+": "+redact.Line(signing.OwnErr.Error()))
		events.Error(EventSignatureError, "Tayra VPN service: "+signing.OwnErr.Error())
	} else {
		l.Log(engine.LevelInfo, signing.LogLine())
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
	srv, err := NewServer(ServerOptions{Log: l, Build: Build, Signed: signing.Signed, HelloTimeout: cfg.HelloTimeout, Access: owner})
	if err != nil {
		return nil, errors.Join(err, l.Close())
	}
	updates := newUpdater(cfg, store, l, signing, events)
	keys := service.NewWGKeys(store, l)
	r := &runner{log: l, keys: keys, cacheDir: cfg.CacheDir(), dns: cfg.TunnelDNS, probeURL: vcfg.ProbeURL,
		logLevel: EngineLogLevel}
	// WFP — первым: при «Подключать VPN при включении компьютера» интернет закрывается раньше всего остального (ниже).
	// WFP или монитор сети не открылись — служба всё равно стартует (интерфейс видит состояние и причину), а «Подключить»
	// отказывает с кодом kill_switch_failed / network_unavailable: без них подключение без утечек невозможно.
	if r.fw, r.fwErr = firewall.Open(exe); r.fwErr != nil {
		l.Log(engine.LevelError, "wfp is not opened (connect will fail with kill_switch_failed): "+redact.Line(r.fwErr.Error()))
		events.Error(EventKillSwitchError, "Tayra VPN service: the kill switch (WFP) is not available, the VPN does not connect: "+
			r.fwErr.Error())
	} else {
		l.Log(engine.LevelInfo, "kill switch: wfp session opened, service sockets matched by "+r.fw.Who)
	}
	// «Подключать VPN при включении компьютера» (bootconnect.go): решение и его причина — строкой журнала всегда.
	first, bootErr := false, error(nil)
	if !cfg.Console {
		first, bootErr = firstStartInBoot()
	}
	atBoot, level, line := BootConnectAtStart(LoadBootConnect(store), first, bootErr, cfg.Console)
	l.Log(level, line)
	fetch := service.Fetcher{Client: &http.Client{Timeout: service.FeedTimeout}, UserAgent: "TayraWindows/" + Build}
	// Проверка сети мимо туннеля (netcheck.go) — после монитора сети (ниже); до неё (HoldAtBoot) слушатель её не зовёт.
	var direct *DirectChecker
	m := service.New(vcfg, l, store, fetch, r, func(st service.Status) {
		direct.Observe(st)
		if err := srv.PublishStatus(st); err != nil {
			l.Log(engine.LevelError, "events: "+err.Error())
		}
	})
	// Решение владельца 03.11.2026: при подключении после включения компьютера интернет закрыт с первого действия службы
	// (kill switch «держать» по сохранённой ленте) — до монитора сети, канала и самого подключения (Restore ниже). Время
	// с включения Windows — в журнале: столько трафик мог идти мимо VPN до запуска службы (фильтры без PERSISTENT, docs/08,
	// «Kill switch с включения компьютера»).
	if atBoot {
		if err := m.HoldAtBoot(); err != nil {
			l.Log(engine.LevelError, "connect at windows start: hold: "+err.Error())
		} else if m.Status().KillSwitch == service.KillSwitchHolding {
			l.Log(engine.LevelInfo, fmt.Sprintf("connect at windows start: the internet is closed %s after windows started "+
				"(uptime without sleep)", windows.DurationSinceBoot().Round(time.Millisecond)))
		}
	}
	if r.mon, r.monErr = winnet.NewMonitor(l); r.monErr != nil {
		l.Log(engine.LevelError, "network monitor is not started (connect will fail with network_unavailable): "+redact.Line(r.monErr.Error()))
	} else {
		r.prot = winnet.NewProtector(r.mon, l)
	}
	// Проверка сети мимо туннеля, пока VPN не подключён: без монитора сети маршрута не узнать — проверки нет (строкой).
	if r.mon != nil {
		direct = NewDirectChecker(DirectCheckerOptions{Log: l, Probes: systemProbes{mon: r.mon},
			Targets: func() []DirectTarget { return DirectTargets(m.FeedHost, vcfg.ProbeURL, l) }, Status: m.Status,
			Announce: func() {
				if err := srv.PublishStatus(m.Status()); err != nil {
					l.Log(engine.LevelError, "events: "+err.Error())
				}
			}})
		srv.SetDirectNet(direct.Result)
		l.Log(engine.LevelInfo, DirectCheckLogLine())
	} else {
		l.Log(engine.LevelWarn, "direct network check: off (the network monitor is not started)")
	}
	srv.SetVPN(m.Status)
	owner.WatchKillSwitch(func() string { return m.Status().KillSwitch })
	registerMethods(srv, methodDeps{machine: m, keys: keys, owner: owner, ids: NewDeviceIDs(store, l, machineModel), logs: l,
		store: store, feeds: feedKeys, updates: updates, log: l})
	go m.Run()
	stopNet := func() {}
	if r.mon != nil {
		stopNet = watchNetwork(r.mon, m, direct)
	}
	policy := ClientPolicy{Image: cfg.ClientImage, Tool: exe, Publisher: signing.ClientCheck()}
	p, err := ListenPipes(srv, DefaultPipes, l, policy.Accept)
	if err != nil {
		l.Log(engine.LevelError, "ipc: "+err.Error())
		stopNet()
		direct.Close()
		updates.Close()
		m.Close()
		r.shutdown()
		return nil, errors.Join(err, l.Close())
	}
	if err := m.Restore(atBoot); err != nil {
		l.Log(engine.LevelError, "vpn restore: "+err.Error())
	}
	// Первая проверка — через паузу DirectCheckDelay: подключение по Restore к тому времени уже идёт (тогда проверки нет),
	// сети ещё нет — итог no_network, а появится сеть — проверку снова запустит её смена (watchNetwork).
	direct.Trigger("service start")
	l.Log(engine.LevelInfo, "service started")
	events.Info(EventServiceStarted, fmt.Sprintf("Tayra VPN service %s started (%s)", Build, SigningMode))
	return &running{log: l, events: events, pipes: p, machine: m, updates: updates, run: r, direct: direct, stopNet: stopNet}, nil
}

// newUpdater — обновление по подписанному списку версий (update.go) с параметрами сборки (ReleaseListPubKeys,
// ReleaseMirrorURL, Build) и режимом подписи; прошлые загрузки и журнал прошлой установки — сначала в журнал и прочь
// (CleanupUpdates). Неверный параметр сборки — обновления выключены со строкой ошибки (CI такую сборку не выпускает).
func newUpdater(cfg Config, store service.Store, l engine.Logger, signing Signing, events EventLog) *Updater {
	dir := filepath.Join(cfg.DataDir, UpdateDirName)
	CleanupUpdates(dir, l)
	keys, err := ParseReleaseListKeys(ReleaseListPubKeys)
	if err != nil {
		l.Log(engine.LevelError, "update: release list keys of this build are invalid, updates are off: "+err.Error())
		keys = nil
	}
	mirror, err := ParseReleaseMirror(ReleaseMirrorURL)
	if err != nil {
		l.Log(engine.LevelError, "update: the mirror of this build is invalid, it is not used: "+err.Error())
		mirror = nil
	}
	code, err := BuildCode(Build)
	if err != nil {
		l.Log(engine.LevelWarn, "update: "+err.Error()+": updates are off")
	}
	u := NewUpdater(UpdaterConfig{Keys: keys, Mirror: mirror, Installed: code, Dir: dir, UserAgent: "TayraWindows/" + Build,
		ListTimeout: UpdateListTimeout, IdleTimeout: UpdateIdleTimeout, Authenticode: signing.InstallerCheck(),
		AuthenticodeMode: signing.AuthenticodeMode(), Started: func(msg string) { events.Info(EventUpdateStarted, msg) }},
		&http.Client{}, store, l, LaunchInstaller)
	for _, line := range u.LogLines() {
		l.Log(engine.LevelInfo, line)
	}
	return u
}

// watchNetwork — смена сети мимо туннеля → переподключение по автомату и проверка сети мимо туннеля, если VPN не
// подключён (direct; события идут пачкой: пауза 1 с после последнего, затем одна проверка).
func watchNetwork(mon *winnet.Monitor, m *service.Machine, direct *DirectChecker) func() {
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
			direct.Trigger("network changed")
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
	r.direct.Close()
	err := r.pipes.Close()
	if err != nil {
		r.log.Log(engine.LevelWarn, "ipc close: "+err.Error())
	}
	r.updates.Close()
	r.machine.Close()
	r.run.shutdown()
	r.log.Log(engine.LevelInfo, "service stopped")
	r.events.Info(EventServiceStopped, "Tayra VPN service stopped: "+reason)
	return errors.Join(err, r.log.Close())
}

// RunService — служба под SCM (svc.Run).
func RunService() error {
	return svc.Run(ServiceName, &handler{})
}

type handler struct{}

// Execute — обработчик SCM: Stop и Shutdown останавливают службу (VPN не отключается: kill switch держит до возвращения
// службы, docs/08); PowerEvent — пробуждение возвращает VPN в прежнее состояние (onPowerEvent); SessionChange — строка журнала: VPN компьютера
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
		reportEvent(EventStartFailed, fmt.Sprintf("Tayra VPN service: start failed: %v", err))
		return true, ExitStartFailed
	}
	cfg := Defaults(dir, exe, false)
	run, err := start(cfg, DataDirSDDL(ServiceSID(ServiceName)), nil)
	if err != nil {
		reportEvent(EventStartFailed, fmt.Sprintf("Tayra VPN service: start failed: %v", err))
		return true, ExitStartFailed
	}
	defer func() {
		if p := recover(); p != nil {
			msg := fmt.Sprintf("panic in the service control loop: %s\n%s", redact.Line(fmt.Sprint(p)), redact.Line(string(debug.Stack())))
			run.log.Log(engine.LevelError, msg)
			reportEvent(EventPanic, "Tayra VPN service: "+msg)
			if err := run.stop("panic"); err != nil {
				reportEvent(EventStopFailed, "Tayra VPN service: stop after panic: "+err.Error())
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
				reportEvent(EventStopFailed, "Tayra VPN service: stop: "+err.Error())
			}
			return false, 0
		case svc.PowerEvent:
			// Пробуждение после сна или гибернации (и быстрого запуска Windows) — VPN в то состояние, которое было (power.go).
			onPowerEvent(run.machine, run.log, c.EventType)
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
		reportEvent(EventStopFailed, "Tayra VPN service: stop: "+err.Error())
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

// reportEvent — сбой до журнала службы или вне его: журнал событий Windows «Приложение», источник EventSource
// (регистрирует установщик — команда install; без регистрации событие видно с пометкой «описание не найдено», текст — в
// данных события). Не записалось и оно — сообщить больше некуда, кроме кода выхода службы для SCM.
func reportEvent(id uint32, msg string) {
	sink := winEventSink{}
	if id == EventStopFailed {
		sink.Warning(id, redact.Line(msg)) //nolint:errcheck // это и есть последний путь сообщить о сбое: дальше — код выхода службы для SCM
		return
	}
	sink.Error(id, redact.Line(msg)) //nolint:errcheck // см. выше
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
