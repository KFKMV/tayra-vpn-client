// Package service — служба VPN без платформы: лента у службы, автомат подключения, подбор варианта по выбору ленты,
// переподключение после смены сети и сна, kill switch по намерению пользователя (docs/08-windows-architecture.md,
// «Служба: автомат»). Сейчас её использует служба Windows (core/winsvc); служба Android — свой автомат на Kotlin
// (ConnectionStateMachine.kt, AutoSelector.kt), перевод Android на этот пакет — этап W5. Здесь — только то, что нужно
// Windows в W1: подключение по очереди кандидатов выбора, без замеров «быстрейшего», без «Вернуть», журнала переключений,
// проверок блокировок и опроса ленты раз в update_minutes (это есть на Android и переедет сюда в W5).
//
// Платформа — интерфейс Runner (Windows: tunnel.Start с Wintun и kill switch WFP; тесты — заглушка). Всё без вызовов
// ОС, поэтому тесты идут на Linux.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Состояния автомата (те же имена, что VpnStateKind интерфейса и ConnectionStateMachine.kt; checking и selecting
// Windows пока не сообщает — фоновой проверки нет, подбор после отказа идёт в reconnecting).
const (
	StateDisconnected  = "disconnected"
	StateConnecting    = "connecting"
	StateProbing       = "probing"
	StateConnected     = "connected"
	StateReconnecting  = "reconnecting"
	StateDisconnecting = "disconnecting"
	StateFailed        = "failed"
)

// States — все состояния (сверка со схемой канала, contract/ipc).
var States = []string{StateDisconnected, StateConnecting, StateProbing, StateConnected, StateReconnecting, StateDisconnecting, StateFailed}

// Kill switch (Status.KillSwitch).
const (
	// KillSwitchOff — фильтров нет: VPN не подключён, интернет обычный.
	KillSwitchOff = "off"
	// KillSwitchOn — фильтры стоят, туннель работает: мимо TUN — только разрешённое (docs/08, «Kill switch»).
	KillSwitchOn = "on"
	// KillSwitchHolding — фильтры стоят, туннеля нет: интернет закрыт, пока VPN не подключится снова или пользователь не
	// нажмёт «Отключить».
	KillSwitchHolding = "holding"
)

// KillSwitches — значения Status.KillSwitch.
var KillSwitches = []string{KillSwitchOff, KillSwitchOn, KillSwitchHolding}

// Шаги подключения (Status.Step; как connectStep Android): feed — запрос ленты, servers — адреса нод и запуск ядра.
const (
	StepFeed    = "feed"
	StepServers = "servers"
)

// Status — состояние службы для интерфейса и журнала: без адресов, ключей и адреса ленты.
type Status struct {
	State     string `json:"state"`
	ErrorCode string `json:"error_code,omitempty"`
	Step      string `json:"connect_step,omitempty"`
	// Current — ключ текущего варианта «нода/id»; "" — туннеля нет.
	Current string `json:"current,omitempty"`
	// ConnectedSinceMillis — начало подключения, мс эпохи (переподключение его не сбрасывает); 0 — не подключено.
	ConnectedSinceMillis int64 `json:"connected_since_ms,omitempty"`
	// KillSwitch — off, on, holding; KillSwitchReason — почему держит: connection_lost, service_restarted,
	// remove_failed, boot_connect.
	KillSwitch       string `json:"kill_switch"`
	KillSwitchReason string `json:"kill_switch_reason,omitempty"`
	// FeedSource — у службы есть адрес ленты устройства (device.set).
	FeedSource bool      `json:"feed_source"`
	Variants   []Variant `json:"variants"`
	// PlacePinned, ProtocolPinned — в ленте выбрано место и протокол (не «Авто»): подбор только внутри выбора.
	PlacePinned    bool `json:"place_pinned"`
	ProtocolPinned bool `json:"protocol_pinned"`
	// FeedRev — номер сохранённой ленты: растёт с каждой новой лентой (подключение, feed.refresh) и при её удалении
	// (device.clear). Интерфейс по его смене перечитывает ленту для экранов (feed.state), как onFeed на Android.
	FeedRev uint64 `json:"feed_rev"`
	// SettingsApply — итог применения новых настроек устройства работающим VPN (как settingsApply службы Android): новая
	// лента пришла, пока VPN подключён или подключается (apply.go). nil — с запуска службы такого не было.
	SettingsApply *SettingsApply `json:"settings_apply,omitempty"`
}

// Причины удержания kill switch (Status.KillSwitchReason).
const (
	HoldConnectionLost   = "connection_lost"
	HoldServiceRestarted = "service_restarted"
	HoldRemoveFailed     = "remove_failed"
	// HoldBootConnect — «Подключать VPN при включении компьютера» (решение владельца 03.11.2026): интернет закрыт с
	// запуска службы после включения Windows, пока VPN не подключится; не подключился — служба пробует снова
	// (BootRetryFirst … BootRetryMax), блокировку снимает только «Отключить» или подключение.
	HoldBootConnect = "boot_connect"
)

// HoldReasons — значения Status.KillSwitchReason (сверка со схемой канала, contract/ipc).
var HoldReasons = []string{HoldConnectionLost, HoldServiceRestarted, HoldRemoveFailed, HoldBootConnect}

// Runner — туннель платформы вместе с kill switch.
type Runner interface {
	// Hold — kill switch без туннеля по настройкам ленты (локальная сеть, tun_exclude; сокеты службы — только DNS имён
	// нод): интернет закрыт до подключения. Подключение при включении компьютера ставит его раньше всего остального
	// (Machine.HoldAtBoot). Ошибка — kill_switch_failed: фильтры не поставлены.
	Hold(feed []byte) error
	// Start — kill switch (сначала: без туннеля всё закрыто) и туннель по ленте с входом key; затем kill switch пускает
	// TUN и адреса входов нод. Ошибка — с кодом (ядро, kill_switch_failed); kill switch тогда остаётся, снимает его Stop.
	Start(ctx context.Context, feed []byte, key string) error
	// Select — сменить вход без закрытия TUN.
	Select(key string) error
	// Probe — замер входа реальным запросом через туннель.
	Probe(ctx context.Context, key string) error
	// Stop — остановить туннель; hold — kill switch остаётся (держит без туннеля), иначе снимается. Ошибка снятия —
	// kill_switch_failed (фильтры остались).
	Stop(hold bool) error
	// Leftover — при запуске службы: стоит ли kill switch от прошлого запуска (служба упала или её остановили, не
	// отключив VPN).
	Leftover() (bool, error)
	// NetworkUp — есть ли сеть мимо туннеля (маршрут по умолчанию).
	NetworkUp() bool
	// RestartNeeded — после смены сети (reconnect): то, от чего зависит конфиг работающего туннеля, сверяется с новой
	// сетью — IPv6 мимо туннеля (шлюз IPv6, tunnel.Tunnel.CheckDirectIPv6). Ответ — причина, по которой туннель нужно
	// поднять заново (Stop с удержанием, затем Start — kill switch ставится заново), или "": туннель годится как есть
	// (туннеля нет — тоже "").
	RestartNeeded(ctx context.Context) string
}

// Config — параметры автомата. Значения по умолчанию — Defaults, все — в журнал при запуске (LogLines).
type Config struct {
	// ConnectFeedWait — сколько ждать ленту при подключении, если есть сохранённая (как connect_feed_wait_ms Android).
	ConnectFeedWait time.Duration
	// ProbeURL, ProbeTimeout — замер варианта (как у службы Android, docs/07, «Параметры службы VPN и ядра»).
	ProbeURL     string
	ProbeTimeout time.Duration
	// NetworkSettle — пауза после смены сети или пробуждения перед проверкой: Windows поднимает интерфейс и маршруты
	// не сразу, события идут пачкой (монитор sing-tun сам ждёт 1 с).
	NetworkSettle time.Duration
	// NetworkWait — сколько ждать сеть при переподключении (как network_wait_s Android, 30 с).
	NetworkWait time.Duration
	// BootNetworkWait — сколько ждать сеть мимо туннеля при подключении после включения компьютера
	// (vpn_connect_on_boot, ConnectAtBoot в Restore): служба TayraVpn стартует с Windows раньше, чем Wi-Fi или кабель
	// получают адрес. 60 с — вдвое дольше NetworkWait: загрузка Windows с входом в Wi-Fi дольше, чем смена сети.
	BootNetworkWait time.Duration
	// BootRetryFirst, BootRetryMax — повтор подключения при включении компьютера, пока интернет закрыт (HoldBootConnect):
	// первая пауза после отказа — BootRetryFirst, затем вдвое дольше каждый раз, но не дольше BootRetryMax. 15 с —
	// Wi-Fi после входа в Windows обычно поднимается за это время; 5 мин — повторы не тратят батарею ноутбука, а смена
	// сети или пробуждение пробуют сразу (Machine.NetworkChanged, Machine.Resumed).
	BootRetryFirst time.Duration
	BootRetryMax   time.Duration
}

// Defaults — значения по умолчанию (docs/07-configuration.md, «Служба Windows»).
func Defaults() Config {
	return Config{ConnectFeedWait: 3 * time.Second, ProbeURL: "http://www.gstatic.com/generate_204",
		ProbeTimeout: 10 * time.Second, NetworkSettle: 2 * time.Second, NetworkWait: 30 * time.Second,
		BootNetworkWait: 60 * time.Second, BootRetryFirst: 15 * time.Second, BootRetryMax: 5 * time.Minute}
}

// LogLines — параметры для журнала при запуске.
func (c Config) LogLines() []string {
	return []string{fmt.Sprintf("vpn defaults: connect_feed_wait=%s feed_timeout=%s probe_url=%s probe_timeout=%s network_settle=%s "+
		"network_wait=%s boot_network_wait=%s boot_retry=%s..%s (default)",
		c.ConnectFeedWait, FeedTimeout, c.ProbeURL, c.ProbeTimeout, c.NetworkSettle, c.NetworkWait, c.BootNetworkWait,
		c.BootRetryFirst, c.BootRetryMax)}
}

// FeedFetcher — запрос ленты (Fetcher; в тестах — заглушка).
type FeedFetcher interface {
	Fetch(ctx context.Context, src Source, etag string) (body []byte, etag2 string, err error)
}

// Machine — автомат подключения: команды выполняются по одной в своей горутине (как поток службы Android), «Отключить»
// прерывает идущее подключение. Каждый переход и отказ — строкой журнала.
type Machine struct {
	cfg   Config
	log   engine.Logger
	store Store
	feeds FeedFetcher
	run   Runner

	mu       sync.Mutex
	st       Status
	view     feedView
	feed     []byte
	listener func(Status)
	opCancel context.CancelFunc
	opGen    uint64
	// holdReason — почему kill switch держит, если подключение не удастся (service_restarted после перезапуска службы);
	// "" — connection_lost. Только в горутине автомата.
	holdReason string
	// lastFeedErr — код отказа последнего запроса ленты ("" — панель ответила); под mu. Его видит интерфейс в feed.state.
	lastFeedErr string
	// bootHeld — kill switch подключения при включении компьютера уже поставлен (HoldAtBoot до Run или connectAtBoot):
	// Restore не принимает его за фильтры прошлого запуска. Только в горутине автомата (и в HoldAtBoot до Run).
	bootHeld bool
	// bootRetry, bootAttempt — повтор подключения при включении компьютера (HoldBootConnect); под mu.
	bootRetry   *time.Timer
	bootAttempt int

	// fetchMu — запросы ленты по одному: подключение и feed.refresh не спрашивают панель одновременно.
	fetchMu sync.Mutex
	// fileMu — чтение и запись записи ленты (state\feed.bin) по одному, коротко: feed.state не ждёт идущий запрос, а
	// чтение не мешает замене файла (переименование на Windows отказывает, пока файл открыт).
	fileMu sync.Mutex

	// pendingFeed — новейшая лента, пришедшая при поднятом или поднимающемся туннеле: её применяет операция applyFeed
	// (applyQueued — она уже в очереди), applyWait — интерфейсу сообщено pending и он ждёт итога; под mu.
	pendingFeed []byte
	applyQueued bool
	applyWait   bool

	ops  chan func(context.Context)
	stop chan struct{}
	done chan struct{}
}

// New — автомат; listener получает каждое новое состояние (событие status канала). Run — запуск горутины.
func New(cfg Config, log engine.Logger, store Store, feeds FeedFetcher, run Runner, listener func(Status)) *Machine {
	m := &Machine{cfg: cfg, log: log, store: store, feeds: feeds, run: run, listener: listener,
		ops: make(chan func(context.Context), 16), stop: make(chan struct{}), done: make(chan struct{})}
	m.st = Status{State: StateDisconnected, KillSwitch: KillSwitchOff, Variants: []Variant{}}
	if _, err := store.Load(StoreSource); err == nil {
		m.st.FeedSource = true
	}
	if b, err := m.savedFeed(); err == nil {
		if v, err := inspect(b.Body); err == nil {
			m.view, m.feed, m.st.Variants = v, b.Body, v.variants
			m.st.PlacePinned, m.st.ProtocolPinned = v.placePinned, v.protocolPinned
		}
	}
	return m
}

// Status — текущее состояние.
func (m *Machine) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st
}

func (m *Machine) set(f func(*Status)) {
	m.mu.Lock()
	prev := m.st
	f(&m.st)
	st := m.st
	m.mu.Unlock()
	if prev.State != st.State || prev.ErrorCode != st.ErrorCode || prev.KillSwitch != st.KillSwitch || prev.Current != st.Current {
		code := ""
		if st.ErrorCode != "" {
			code = " code=" + st.ErrorCode
		}
		m.log.Log(engine.LevelInfo, fmt.Sprintf("vpn status: %s%s current=%s kill_switch=%s%s", st.State, code, cmpOr(st.Current, "-"),
			st.KillSwitch, map[bool]string{true: " (" + st.KillSwitchReason + ")", false: ""}[st.KillSwitchReason != ""]))
	}
	if m.listener != nil {
		m.listener(st)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Run — горутина автомата до Close. Перехват паники: строка журнала с местом, состояние — отказ internal_error, служба
// жива.
func (m *Machine) Run() {
	defer close(m.done)
	for {
		select {
		case <-m.stop:
			return
		case op := <-m.ops:
			m.exec(op)
		}
	}
}

func (m *Machine) exec(op func(context.Context)) {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.opGen++
	m.opCancel = cancel
	m.mu.Unlock()
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			m.log.Log(engine.LevelError, "vpn: panic in the connection machine: "+redact.Line(fmt.Sprint(r)))
			m.set(func(s *Status) { s.State, s.ErrorCode, s.Step = StateFailed, coreerr.InternalError, "" })
		}
	}()
	op(ctx)
}

func (m *Machine) post(op func(context.Context)) error {
	select {
	case m.ops <- op:
		return nil
	default:
		return codeErr(coreerr.InternalError, "vpn machine queue is full")
	}
}

// Close — остановить горутину (туннель и kill switch не трогаются: при остановке службы их решает Shutdown).
func (m *Machine) Close() {
	m.stopBootRetry(true)
	m.cancelOp()
	close(m.stop)
	<-m.done
}

func (m *Machine) cancelOp() {
	m.mu.Lock()
	c := m.opCancel
	m.mu.Unlock()
	if c != nil {
		c()
	}
}

// SetSource — адрес ленты устройства (device.set). Неверный — feed_source_invalid, ничего не сохраняется.
func (m *Machine) SetSource(src Source) error {
	if err := src.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(src)
	if err != nil {
		return fmt.Errorf("encode feed source: %w", err)
	}
	if err := m.store.Save(StoreSource, b); err != nil {
		return fmt.Errorf("save feed source: %w", err)
	}
	m.log.Log(engine.LevelInfo, "feed source set (device feed url saved under dpapi)")
	m.set(func(s *Status) { s.FeedSource = true })
	return nil
}

// ClearSource — выход или удаление устройства (device.clear): источник и лента удаляются, VPN отключается.
func (m *Machine) ClearSource() error {
	if err := m.Disconnect(); err != nil {
		return err
	}
	return m.post(func(context.Context) {
		var errs []error
		m.fileMu.Lock()
		for _, n := range []string{StoreSource, StoreFeed} {
			if err := m.store.Delete(n); err != nil && !isNotExist(err) {
				errs = append(errs, err)
			}
		}
		m.fileMu.Unlock()
		if err := errors.Join(errs...); err != nil {
			m.log.Log(engine.LevelError, "feed source not cleared: "+redact.Line(err.Error()))
		} else {
			m.log.Log(engine.LevelInfo, "feed source and saved feed cleared")
		}
		m.mu.Lock()
		m.feed, m.view, m.lastFeedErr = nil, feedView{}, ""
		m.mu.Unlock()
		m.set(func(s *Status) {
			s.FeedSource, s.Variants, s.PlacePinned, s.ProtocolPinned = false, []Variant{}, false, false
			s.FeedRev++
		})
	})
}

// Connect — «Подключить» (место и вариант — по выбору ленты, как на Android).
func (m *Machine) Connect() error {
	m.log.Log(engine.LevelInfo, "connect requested")
	return m.post(func(ctx context.Context) { m.connect(ctx, false) })
}

// Disconnect — «Отключить»: прерывает идущее подключение, останавливает туннель и снимает kill switch.
func (m *Machine) Disconnect() error {
	m.log.Log(engine.LevelInfo, "disconnect requested")
	m.cancelOp()
	return m.post(func(context.Context) { m.disconnect() })
}

// DisconnectWhileHolding — «Отключить» не владельца устройства (решение владельца 01.11.2026; docs/08, «Владелец
// устройства и другие пользователи Windows»): только пока kill switch держит без туннеля (KillSwitchHolding) — VPN
// владельца оставил компьютер без интернета, и снять блокировку может любой его пользователь. Проверка состояния и
// прерывание идущей операции (подключение заново после перезапуска службы) — под одним замком: состояние не сменится
// между ними. false — kill switch не держит: ничего не сделано, отказ — у вызывающего.
func (m *Machine) DisconnectWhileHolding() (bool, error) {
	m.mu.Lock()
	holding := m.st.KillSwitch == KillSwitchHolding
	if holding && m.opCancel != nil {
		m.opCancel()
	}
	m.mu.Unlock()
	if !holding {
		return false, nil
	}
	m.log.Log(engine.LevelInfo, "disconnect requested while the kill switch holds without a tunnel")
	return true, m.post(func(context.Context) { m.disconnect() })
}

// NetworkChanged — сеть мимо туннеля сменилась (why — для журнала): подключено — переподключение; интернет закрыт
// после отказа подключения при включении компьютера — попытка сразу, не дожидаясь паузы повтора.
func (m *Machine) NetworkChanged(why string) error {
	return m.post(func(ctx context.Context) { m.reconnect(ctx, why) })
}

// Resumed — Windows проснулась после сна или гибернации, в том числе после «Завершения работы» с быстрым запуском
// (решение владельца 03.11.2026: это гибернация ядра, служба не перезапускается — VPN возвращается в то состояние,
// которое было). Состояние автомата пережило гибернацию вместе с процессом службы; намерение (state\intent.bin) — в
// строке журнала для сверки:
//   - было подключено (или переподключается) — переподключение, kill switch держит по намерению пользователя;
//   - kill switch держал без туннеля после отказа — подключение снова (с удержанием), а если держал из-за неудачного
//     снятия (remove_failed: пользователь нажал «Отключить») — снова снять;
//   - было «не подключено» (в том числе «Отключить» перед выключением) — остаётся отключённым, даже если включено
//     «Подключать VPN при включении компьютера»: явное «Отключить» пользователя важнее, настройка — для настоящего
//     включения компьютера (холодный запуск, BootMark).
func (m *Machine) Resumed(why string) error {
	return m.post(func(ctx context.Context) { m.resumed(ctx, why) })
}

func (m *Machine) resumed(ctx context.Context, why string) {
	st := m.Status()
	_, ierr := m.store.Load(StoreIntent)
	intent := map[bool]string{true: "connected", false: "none"}[ierr == nil]
	line := func(restoring, what string) {
		m.log.Log(engine.LevelInfo, fmt.Sprintf("%s: restoring %s (vpn %s, kill switch %s, saved intent %s): %s", why,
			restoring, st.State, st.KillSwitch, intent, what))
	}
	switch {
	case st.State == StateConnected || st.State == StateReconnecting:
		line("connected", "checking the connection")
		m.reconnect(ctx, why)
	case st.KillSwitch == KillSwitchHolding && st.KillSwitchReason == HoldRemoveFailed:
		line("disconnected", "removing the kill switch again")
		m.disconnect()
	case st.State == StateFailed && st.KillSwitch == KillSwitchHolding:
		line("connected", "the kill switch holds without a tunnel: connecting again")
		m.stopBootRetry(false)
		m.connectNow(ctx, true)
	case st.State == StateConnecting || st.State == StateProbing || st.State == StateDisconnecting:
		line(st.State, "already in progress")
	default:
		line("disconnected", "the vpn stays disconnected")
		if ierr == nil {
			m.log.Log(engine.LevelWarn, fmt.Sprintf("%s: the saved intent says connected, but the vpn was %s: clearing the intent", why, st.State))
			m.clearIntent()
		}
	}
}

// Restore — сверка при запуске службы (docs/08, «Kill switch: после перезапуска службы»); connectAtBoot — это первый
// запуск службы после включения Windows и владелец устройства включил «Подключать VPN при включении компьютера»
// (vpn_connect_on_boot; решает служба Windows, winsvc.BootConnectAtStart):
//   - kill switch от прошлого запуска стоит и пользователь VPN не отключал (служба упала) — kill switch держит, служба
//     подключается снова по сохранённой ленте; не вышло — отказ, kill switch держит до «Отключить» (connectAtBoot тут
//     ни при чём: фильтры без PERSISTENT перезагрузку не переживают, значит, Windows не перезагружалась);
//   - kill switch стоит, а VPN отключали (сбой посреди отключения) — снимается;
//   - connectAtBoot — подключение после включения компьютера (connectAtBoot ниже): kill switch держит с запуска службы
//     (HoldAtBoot), отказ его не снимает — повторы, пока VPN не подключится или пользователь не нажмёт «Отключить»
//     (решение владельца 03.11.2026; правило первой попытки здесь не действует). Фильтры, которые поставил HoldAtBoot,
//     — не «kill switch прошлого запуска»;
//   - kill switch нет, а VPN был подключён (Windows перезагрузилась: фильтры не пережили её) и connectAtBoot нет — VPN
//     сам не подключается, намерение сбрасывается.
func (m *Machine) Restore(connectAtBoot bool) error {
	return m.post(func(ctx context.Context) {
		leftover, err := m.run.Leftover()
		if err != nil {
			m.log.Log(engine.LevelError, "kill switch state is unknown: "+redact.Line(err.Error()))
		}
		_, ierr := m.store.Load(StoreIntent)
		intent := ierr == nil
		switch {
		case connectAtBoot && m.bootHeld:
			m.connectAtBoot(ctx)
		case leftover && intent:
			m.log.Log(engine.LevelWarn, "kill switch from the previous service run is holding (the vpn was not disconnected): connecting again")
			m.holdReason = HoldServiceRestarted
			m.set(func(s *Status) { s.KillSwitch, s.KillSwitchReason = KillSwitchHolding, HoldServiceRestarted })
			m.connect(ctx, true)
		case leftover:
			m.log.Log(engine.LevelWarn, "kill switch from the previous service run without a connected vpn: removing it")
			m.set(func(s *Status) { s.KillSwitch, s.KillSwitchReason = KillSwitchHolding, HoldServiceRestarted })
			m.disconnect()
		case connectAtBoot:
			if intent {
				m.log.Log(engine.LevelInfo, "the vpn was connected before windows restarted")
			}
			m.connectAtBoot(ctx)
		case intent:
			m.log.Log(engine.LevelInfo, "the vpn was connected before windows restarted: not connecting by itself "+
				"(connect at windows start is off or this is not the first service start since windows started)")
			m.clearIntent()
		}
	})
}

// HoldAtBoot — первое действие службы при подключении после включения компьютера (решение владельца 03.11.2026; зовёт
// служба Windows сразу после открытия WFP, до канала и монитора сети; только до Run — поля автомата ещё ничьи):
// kill switch «держать» по сохранённой ленте, намерение «подключено» (после сбоя службы сверка kill switch подключит
// снова, а не снимет фильтры), состояние «подключаемся» с kill_switch: holding (boot_connect). Подключение — дальше, в
// Restore(true). Без адреса ленты (не выполнен вход) или без сохранённой ленты подключать нечем — интернет не
// закрывается; причину пишет connectAtBoot. Ошибка — фильтры не поставлены (kill_switch_failed): connectAtBoot
// попробует снова и откажет с кодом.
func (m *Machine) HoldAtBoot() error {
	if _, err := m.source(); err != nil {
		return nil
	}
	saved, have := m.saved()
	if !have {
		return nil
	}
	return m.holdAtBoot(saved.Body)
}

func (m *Machine) holdAtBoot(feed []byte) error {
	if err := m.run.Hold(feed); err != nil {
		m.log.Log(engine.LevelError, "connect at windows start: the internet is not closed, the kill switch is not applied: "+
			redact.Line(err.Error()))
		return err
	}
	if err := m.store.Save(StoreIntent, []byte("connected")); err != nil {
		m.log.Log(engine.LevelError, "vpn intent not saved (after a service crash the kill switch would be removed): "+redact.Line(err.Error()))
	}
	m.bootHeld, m.holdReason = true, HoldBootConnect
	m.log.Log(engine.LevelInfo, "connect at windows start: the internet is closed until the vpn connects (kill switch "+
		"holding, boot_connect); it is removed only by connecting or by «Disconnect»")
	m.set(func(s *Status) {
		s.State, s.ErrorCode, s.Step = StateConnecting, "", StepFeed
		s.KillSwitch, s.KillSwitchReason = KillSwitchHolding, HoldBootConnect
	})
	return nil
}

// connectAtBoot — «Подключать VPN при включении компьютера» (vpn_connect_on_boot, как BootReceiver Android; docs/07,
// «Подключение при включении компьютера»): как «Подключить» по сохранённой ленте с выбором места и протокола из неё.
// Каждый отказ — строка журнала с кодом, ничего не молча:
//   - нет адреса ленты устройства (в приложении не выполнен вход, «Выйти», clear-device) — не подключается, интернет не
//     закрывается, состояние остаётся «не подключено» (подключать нечего: так же, как autoconnect_signed_out на Android);
//   - нет сохранённой ленты — отказ feed_missing (виден в приложении), интернет не закрывается: без ленты подключиться
//     нечем, а запрос ленты к панели kill switch бы не пустил;
//   - иначе kill switch держит с запуска службы (HoldAtBoot) и отказ его не снимает (решение владельца 03.11.2026, в
//     отличие от правила первой попытки «Подключить»): нет сети мимо туннеля за BootNetworkWait — network_unavailable,
//     отказ подключения — его код; затем повторы (scheduleBootRetry), пока VPN не подключится или пользователь не
//     нажмёт «Отключить».
func (m *Machine) connectAtBoot(ctx context.Context) {
	if _, err := m.source(); err != nil {
		code := cmpOr(Code(err), coreerr.InternalError)
		m.log.Log(engine.LevelWarn, fmt.Sprintf("connect at windows start: not connecting (%s): %s; the internet is not "+
			"closed; the app connects after signing in", code, redact.Line(err.Error())))
		m.clearIntent()
		return
	}
	saved, have := m.saved()
	if !have {
		m.log.Log(engine.LevelWarn, "connect at windows start: not connecting (feed_missing): there is no saved feed yet; "+
			"the internet is not closed")
		m.fail(ctx, codeErr(CodeFeedMissing, "connect at windows start: there is no saved feed"), false)
		return
	}
	if !m.bootHeld {
		if err := m.holdAtBoot(saved.Body); err != nil {
			m.fail(ctx, err, false)
			return
		}
	}
	if !m.run.NetworkUp() {
		m.log.Log(engine.LevelInfo, fmt.Sprintf("connect at windows start: waiting up to %s for a network outside the tunnel",
			m.cfg.BootNetworkWait))
		deadline := time.Now().Add(m.cfg.BootNetworkWait)
		for !m.run.NetworkUp() {
			if time.Now().After(deadline) {
				m.fail(ctx, codeErr(CodeNetworkUnavailable, "connect at windows start: no network outside the tunnel in %s",
					m.cfg.BootNetworkWait), true)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
	m.log.Log(engine.LevelInfo, "connect at windows start (vpn_connect_on_boot): connecting with the saved feed and its choice")
	// Не connect: состояние уже «подключаемся» (HoldAtBoot), connect принял бы его за идущее подключение.
	m.connectNow(ctx, true)
}

// scheduleBootRetry — следующая попытка подключения при включении компьютера, пока интернет закрыт (HoldBootConnect):
// пауза BootRetryFirst, затем вдвое дольше, не дольше BootRetryMax; строка журнала с номером попытки и паузой.
func (m *Machine) scheduleBootRetry() {
	m.mu.Lock()
	if m.bootRetry != nil {
		m.bootRetry.Stop()
	}
	delay := m.cfg.BootRetryFirst
	for i := 0; i < m.bootAttempt && delay < m.cfg.BootRetryMax; i++ {
		delay *= 2
	}
	delay = min(delay, m.cfg.BootRetryMax)
	m.bootAttempt++
	n := m.bootAttempt
	m.bootRetry = time.AfterFunc(delay, func() {
		if err := m.post(func(ctx context.Context) { m.retryAtBoot(ctx, fmt.Sprintf("retry %d", n)) }); err != nil {
			m.log.Log(engine.LevelError, "connect at windows start: retry is not queued: "+err.Error())
			m.scheduleBootRetry()
		}
	})
	m.mu.Unlock()
	m.log.Log(engine.LevelWarn, fmt.Sprintf("connect at windows start: attempt %d failed, the internet stays closed; retrying in %s "+
		"(the kill switch holds until the vpn connects or «Disconnect»)", n, delay))
}

// stopBootRetry — отменить ждущий повтор; reset — и счёт попыток (подключено, «Отключить», автомат закрывается), без
// него — следующая пауза продолжает рост (попытка сразу после смены сети или пробуждения).
func (m *Machine) stopBootRetry(reset bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bootRetry != nil {
		m.bootRetry.Stop()
		m.bootRetry = nil
	}
	if reset {
		m.bootAttempt = 0
	}
}

// retryAtBoot — попытка подключения при включении компьютера, пока интернет закрыт (повтор по таймеру или смена сети).
// Состояние сменилось (подключено, «Отключить», идёт подключение) — ничего: строка журнала. Сети ещё нет — следующая
// пауза без попытки.
func (m *Machine) retryAtBoot(ctx context.Context, why string) {
	st := m.Status()
	if m.holdReason != HoldBootConnect || st.State != StateFailed || st.KillSwitch != KillSwitchHolding {
		m.log.Log(engine.LevelDebug, fmt.Sprintf("connect at windows start: %s skipped: the vpn is %s, kill switch %s", why,
			st.State, st.KillSwitch))
		return
	}
	if !m.run.NetworkUp() {
		m.log.Log(engine.LevelInfo, fmt.Sprintf("connect at windows start: %s: no network outside the tunnel yet", why))
		m.scheduleBootRetry()
		return
	}
	m.log.Log(engine.LevelInfo, fmt.Sprintf("connect at windows start: %s while the internet is closed: connecting", why))
	m.connectNow(ctx, true)
}

func (m *Machine) clearIntent() {
	if err := m.store.Delete(StoreIntent); err != nil && !isNotExist(err) {
		m.log.Log(engine.LevelError, "vpn intent not cleared: "+redact.Line(err.Error()))
	}
}

func (m *Machine) savedFeed() (savedFeed, error) {
	m.fileMu.Lock()
	b, err := m.store.Load(StoreFeed)
	m.fileMu.Unlock()
	if err != nil {
		return savedFeed{}, err
	}
	var s savedFeed
	if err := json.Unmarshal(b, &s); err != nil {
		return savedFeed{}, fmt.Errorf("saved feed: %w", err)
	}
	return s, nil
}

// source — адрес ленты устройства из хранилища; нет — feed_source_missing.
func (m *Machine) source() (Source, error) {
	raw, err := m.store.Load(StoreSource)
	if err != nil {
		if isNotExist(err) {
			return Source{}, codeErr(CodeFeedSourceMissing, "the service has no device feed url (device.set)")
		}
		return Source{}, fmt.Errorf("feed source: %w", err)
	}
	var src Source
	if err := json.Unmarshal(raw, &src); err != nil {
		return Source{}, fmt.Errorf("feed source: %w", err)
	}
	return src, nil
}

// saved — сохранённая лента (have — она есть); испорченная — строка журнала и «нет».
func (m *Machine) saved() (saved savedFeed, have bool) {
	saved, err := m.savedFeed()
	if err != nil && !isNotExist(err) {
		m.log.Log(engine.LevelWarn, "saved feed is not readable and is ignored: "+redact.Line(err.Error()))
	}
	return saved, err == nil
}

// keepFeed — новая лента от панели: в хранилище (не сохранилась — строка журнала, лента всё равно в ходу), номер ленты
// в состоянии растёт. Без ETag — строка журнала: следующий запрос пойдёт без If-None-Match.
func (m *Machine) keepFeed(body []byte, etag string) savedFeed {
	if etag == "" {
		m.log.Log(engine.LevelWarn, "native-v1 feed has no ETag: the next request goes without If-None-Match")
	}
	sf := savedFeed{Body: body, ETag: etag, FetchedAt: time.Now()}
	b, err := json.Marshal(sf)
	if err == nil {
		m.fileMu.Lock()
		err = m.store.Save(StoreFeed, b)
		m.fileMu.Unlock()
	}
	if err != nil {
		m.log.Log(engine.LevelError, "new feed is not saved (it is used anyway): "+redact.Line(err.Error()))
	}
	m.set(func(s *Status) { s.FeedRev++ })
	return sf
}

func (m *Machine) noteFeedErr(code string) {
	m.mu.Lock()
	m.lastFeedErr = code
	m.mu.Unlock()
}

// fetchFeed — лента перед подключением: запрос по ETag; есть сохранённая — ждать не дольше ConnectFeedWait, затем
// сохранённая (явный запасной путь со строкой журнала); нет — до FeedTimeout.
func (m *Machine) fetchFeed(ctx context.Context) ([]byte, error) {
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	src, err := m.source()
	if err != nil {
		return nil, err
	}
	saved, have := m.saved()
	wait := FeedTimeout
	if have {
		wait = m.cfg.ConnectFeedWait
	}
	m.log.Log(engine.LevelInfo, fmt.Sprintf("connect: requesting the feed: waiting up to %s%s", wait,
		map[bool]string{true: ", then connecting with the saved one", false: " (no saved feed)"}[have]))
	start := time.Now()
	fctx, cancel := context.WithTimeout(ctx, wait)
	body, etag, err := m.feeds.Fetch(fctx, src, map[bool]string{true: saved.ETag, false: ""}[have])
	cancel()
	switch {
	case err == nil && body == nil && have:
		m.noteFeedErr("")
		m.log.Log(engine.LevelInfo, fmt.Sprintf("connect: the feed request answered in %d ms: not modified", time.Since(start).Milliseconds()))
		return saved.Body, nil
	case err == nil && body != nil:
		m.noteFeedErr("")
		m.keepFeed(body, etag)
		m.log.Log(engine.LevelInfo, fmt.Sprintf("connect: the feed request answered in %d ms: new feed (%d bytes)", time.Since(start).Milliseconds(), len(body)))
		return body, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case have:
		code := cmpOr(Code(err), FeedNetwork)
		if err == nil {
			code = FeedResponseInvalid
		}
		m.noteFeedErr(code)
		m.log.Log(engine.LevelWarn, fmt.Sprintf("feed not refreshed before connecting (%s): using the saved one (saved %d min ago)",
			code, int(time.Since(saved.FetchedAt).Minutes())))
		return saved.Body, nil
	case err == nil:
		m.noteFeedErr(FeedResponseInvalid)
		return nil, codeErr(CodeFeedMissing, "the panel answered not modified, but there is no saved feed")
	}
	m.noteFeedErr(cmpOr(Code(err), FeedNetwork))
	m.log.Log(engine.LevelWarn, "feed request failed and there is no saved feed: "+redact.Line(err.Error()))
	return nil, codeErr(CodeFeedMissing, "no feed: %s", cmpOr(Code(err), FeedNetwork))
}

// connect — подключение: лента, кандидаты, kill switch и туннель, замер по очереди. hold — отказ оставляет kill switch
// (подключение после перезапуска службы: пользователь VPN не отключал).
func (m *Machine) connect(ctx context.Context, hold bool) {
	switch m.Status().State {
	case StateConnecting, StateProbing, StateConnected, StateReconnecting:
		m.log.Log(engine.LevelInfo, "connect: the vpn is already "+m.Status().State)
		return
	}
	m.connectNow(ctx, hold)
}

// connectNow — подключение без проверки «уже подключается» (connect и connectAtBoot).
func (m *Machine) connectNow(ctx context.Context, hold bool) {
	// Kill switch уже стоит (VPN отказал после подключения, служба перезапустилась) — пользователь VPN не отключал:
	// отказ нового подключения его тоже не снимает.
	hold = hold || m.Status().KillSwitch != KillSwitchOff
	m.set(func(s *Status) {
		s.State, s.ErrorCode, s.Step, s.Current, s.ConnectedSinceMillis = StateConnecting, "", StepFeed, "", 0
	})
	body, err := m.fetchFeed(ctx)
	if err != nil {
		m.fail(ctx, err, hold)
		return
	}
	v, err := inspect(body)
	if err != nil {
		m.fail(ctx, err, hold)
		return
	}
	m.mu.Lock()
	m.feed, m.view = body, v
	m.mu.Unlock()
	m.set(func(s *Status) {
		s.Variants, s.Step, s.PlacePinned, s.ProtocolPinned = v.variants, StepServers, v.placePinned, v.protocolPinned
	})
	if len(v.candidates) == 0 {
		m.fail(ctx, coreerr.New(coreerr.NoUsableEndpoint, "no endpoint of the device choice can start in this build"), hold)
		return
	}
	if err := m.store.Save(StoreIntent, []byte("connected")); err != nil {
		m.log.Log(engine.LevelError, "vpn intent not saved (after a service crash the kill switch would be removed): "+redact.Line(err.Error()))
	}
	since := time.Now()
	if key, err := m.startAndProbe(ctx, body, v); err == nil {
		m.connected(key, since)
		return
	} else if ctx.Err() == nil {
		m.fail(ctx, err, hold)
	}
}

// startAndProbe — туннель с первым кандидатом, который стартует, затем замер кандидатов по очереди (смена входа — без
// закрытия TUN). Ответ — ключ ответившего варианта.
func (m *Machine) startAndProbe(ctx context.Context, body []byte, v feedView) (string, error) {
	var started string
	var startErr error
	for _, k := range v.candidates {
		startErr = m.run.Start(ctx, body, k)
		if startErr == nil {
			started = k
			break
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if coreerr.Code(startErr) != coreerr.EndpointNotFound {
			return "", startErr
		}
		m.log.Log(engine.LevelWarn, fmt.Sprintf("connect: %s cannot start, trying the next: %s", k, redact.Line(startErr.Error())))
	}
	if started == "" {
		return "", startErr
	}
	m.set(func(s *Status) {
		s.State, s.Step, s.KillSwitch, s.KillSwitchReason = StateProbing, "", KillSwitchOn, ""
	})
	return m.probeCandidates(ctx, v, started)
}

// probeCandidates — замер: сначала current, затем остальные кандидаты по порядку ленты.
func (m *Machine) probeCandidates(ctx context.Context, v feedView, current string) (string, error) {
	order := append([]string{current}, without(v.candidates, current)...)
	for i, k := range order {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if k != current || i > 0 {
			if err := m.run.Select(k); err != nil {
				m.log.Log(engine.LevelWarn, fmt.Sprintf("probe: %s is not selected: %s", k, redact.Line(err.Error())))
				continue
			}
		}
		pctx, cancel := context.WithTimeout(ctx, m.cfg.ProbeTimeout)
		err := m.run.Probe(pctx, k)
		cancel()
		if err == nil {
			m.log.Log(engine.LevelInfo, fmt.Sprintf("probe: %s answered (%d of %d tried)", k, i+1, len(order)))
			return k, nil
		}
		m.log.Log(engine.LevelWarn, fmt.Sprintf("probe: %s did not answer (%s)", k, cmpOr(Code(err), "probe_failed")))
	}
	return "", codeErr(v.noWorkingCode(), "none of %d variant(s) answered", len(order))
}

func without(s []string, x string) []string {
	var out []string
	for _, v := range s {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

func (m *Machine) connected(key string, since time.Time) {
	m.holdReason = ""
	m.stopBootRetry(true)
	m.set(func(s *Status) {
		s.State, s.ErrorCode, s.Step, s.Current, s.KillSwitch, s.KillSwitchReason = StateConnected, "", "", key, KillSwitchOn, ""
		if s.ConnectedSinceMillis == 0 {
			s.ConnectedSinceMillis = since.UnixMilli()
		}
	})
}

// fail — отказ с кодом: туннель останавливается; hold — kill switch держит (пользователь VPN не отключал), иначе
// снимается.
func (m *Machine) fail(ctx context.Context, err error, hold bool) {
	if ctx.Err() != nil {
		// «Отключить» прервал подключение: итог — у disconnect.
		return
	}
	code := Code(err)
	if code == "" {
		code = coreerr.InternalError
		m.log.Log(engine.LevelError, "vpn: error without a code: "+redact.Line(err.Error()))
	}
	m.log.Log(engine.LevelWarn, fmt.Sprintf("connect failed (%s): %s", code, redact.Line(err.Error())))
	ks, reason := KillSwitchOff, ""
	if serr := m.run.Stop(hold); serr != nil {
		m.log.Log(engine.LevelError, "vpn: stop after a failure: "+redact.Line(serr.Error()))
		ks, reason = KillSwitchHolding, HoldRemoveFailed
	}
	if hold {
		ks, reason = KillSwitchHolding, cmpOr(m.holdReason, HoldConnectionLost)
	} else {
		m.clearIntent()
	}
	m.set(func(s *Status) {
		s.State, s.ErrorCode, s.Step, s.Current, s.ConnectedSinceMillis = StateFailed, code, "", "", 0
		s.KillSwitch, s.KillSwitchReason = ks, reason
	})
	if hold && m.holdReason == HoldBootConnect {
		m.scheduleBootRetry()
	}
}

func (m *Machine) disconnect() {
	// «Отключить» снимает и удержание подключения при включении компьютера: повторов больше нет.
	m.stopBootRetry(true)
	m.holdReason = ""
	st := m.Status()
	if st.State == StateDisconnected && st.KillSwitch == KillSwitchOff {
		m.log.Log(engine.LevelInfo, "disconnect: the vpn is not connected")
		m.clearIntent()
		return
	}
	m.set(func(s *Status) { s.State, s.Step = StateDisconnecting, "" })
	m.clearIntent()
	if err := m.run.Stop(false); err != nil {
		m.log.Log(engine.LevelError, "disconnect: kill switch is not removed: "+redact.Line(err.Error()))
		m.set(func(s *Status) {
			s.State, s.ErrorCode, s.Current, s.ConnectedSinceMillis = StateFailed, CodeKillSwitchFailed, "", 0
			s.KillSwitch, s.KillSwitchReason = KillSwitchHolding, HoldRemoveFailed
		})
		return
	}
	m.set(func(s *Status) {
		s.State, s.ErrorCode, s.Current, s.ConnectedSinceMillis = StateDisconnected, "", "", 0
		s.KillSwitch, s.KillSwitchReason = KillSwitchOff, ""
	})
}

// reconnect — после смены сети или сна: подключено — ждём сеть, замер текущего варианта, затем остальных; не ответил
// ни один — туннель заново (адреса нод могли смениться вместе с DNS сети) и замер; не вышло — отказ, kill switch держит.
func (m *Machine) reconnect(ctx context.Context, why string) {
	st := m.Status()
	if st.State == StateFailed && st.KillSwitch == KillSwitchHolding && m.holdReason == HoldBootConnect {
		m.stopBootRetry(false)
		m.retryAtBoot(ctx, why)
		return
	}
	if st.State != StateConnected && st.State != StateReconnecting {
		m.log.Log(engine.LevelDebug, fmt.Sprintf("%s: the vpn is %s, nothing to reconnect", why, st.State))
		return
	}
	m.log.Log(engine.LevelInfo, fmt.Sprintf("%s: checking the connection", why))
	m.set(func(s *Status) { s.State = StateReconnecting })
	select {
	case <-ctx.Done():
		return
	case <-time.After(m.cfg.NetworkSettle):
	}
	deadline := time.Now().Add(m.cfg.NetworkWait)
	for !m.run.NetworkUp() {
		if time.Now().After(deadline) {
			m.fail(ctx, codeErr(CodeNetworkUnavailable, "no network outside the tunnel in %s", m.cfg.NetworkWait), true)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	m.mu.Lock()
	body, v := m.feed, m.view
	m.mu.Unlock()
	since := time.UnixMilli(st.ConnectedSinceMillis)
	// Конфиг туннеля зависит от сети (IPv6 мимо туннеля): не годится — сразу заново, замер старого туннеля не нужен.
	if stale := m.run.RestartNeeded(ctx); stale != "" {
		m.log.Log(engine.LevelInfo, fmt.Sprintf("%s: %s: starting the tunnel again", why, stale))
	} else if key, err := m.probeCandidates(ctx, v, st.Current); err == nil {
		m.log.Log(engine.LevelInfo, fmt.Sprintf("%s: reconnected through %s", why, key))
		m.connected(key, since)
		return
	} else if ctx.Err() != nil {
		return
	} else {
		m.log.Log(engine.LevelWarn, fmt.Sprintf("%s: no variant answered through the running tunnel: starting the tunnel again", why))
	}
	if err := m.run.Stop(true); err != nil {
		m.log.Log(engine.LevelError, "reconnect: stop the tunnel: "+redact.Line(err.Error()))
	}
	key, err := m.startAndProbe(ctx, body, v)
	if err == nil {
		m.connected(key, since)
		return
	}
	m.fail(ctx, err, true)
}
