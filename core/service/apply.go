package service

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Новая лента при поднятом туннеле (docs/08, «Служба: автомат»; как applyFeedWhileConnected службы Android, docs/07,
// «Лента в службе»): настройки устройства, сменённые при подключённом VPN, применяются сразу, а не при следующем
// подключении (полевой журнал 0.9.3, 05.11.2026: «Доступ к локальной сети» менялся только после «Отключить» —
// «Подключить»).

// Итоги применения настроек устройства (SettingsApply.Result; те же, что settingsApply службы Android).
const (
	// ApplyApplied — туннель работает на новой ленте (перестроен или подключения те же).
	ApplyApplied = "applied"
	// ApplyPending — VPN подключается или проверяет подключение: лента применится, когда он подключится.
	ApplyPending = "pending"
	// ApplyFailed — не применилась (Code): туннель на новой ленте не поднялся — VPN в отказе, kill switch держит (экран:
	// «VPN отключён: код. Подключитесь снова»).
	ApplyFailed = "failed"
)

// ApplyResults — значения SettingsApply.Result (сверка со схемой канала, contract/ipc).
var ApplyResults = []string{ApplyApplied, ApplyPending, ApplyFailed}

// SettingsApply — итог применения новых настроек устройства работающим VPN (Status.SettingsApply). Сообщается, только
// если в новой ленте другие настройки (nativev1.SettingsFingerprint) или интерфейсу уже сообщено pending.
type SettingsApply struct {
	// AtMillis — когда, мс эпохи; растёт с каждым итогом (экран ждёт итог новее своего сохранения).
	AtMillis int64  `json:"at_ms"`
	Result   string `json:"result"`
	// Code — код отказа (docs/05-errors.md) при failed.
	Code string `json:"code,omitempty"`
}

// reportApply — итог применения настроек: строка журнала и состояние интерфейсу (событие status).
func (m *Machine) reportApply(result, code, state string) {
	switch result {
	case ApplyApplied:
		m.log.Log(engine.LevelInfo, "device settings applied: the tunnel runs on the new feed without disconnecting")
	case ApplyPending:
		m.log.Log(engine.LevelInfo, fmt.Sprintf("device settings changed while %s: applied once connected", state))
	default:
		m.log.Log(engine.LevelWarn, fmt.Sprintf("device settings not applied: %s code=%s", result, code))
	}
	m.set(func(s *Status) {
		at := time.Now().UnixMilli()
		if s.SettingsApply != nil && at <= s.SettingsApply.AtMillis {
			at = s.SettingsApply.AtMillis + 1
		}
		s.SettingsApply = &SettingsApply{AtMillis: at, Result: result, Code: code}
	})
}

// settingsDiffer — у лент разные настройки устройства (settings без protocol). Отпечаток не считается (лента не JSON) —
// «разные»: итог применения тогда сообщается, а не теряется.
func settingsDiffer(a, b []byte) bool {
	fa, errA := nativev1.SettingsFingerprint(a)
	fb, errB := nativev1.SettingsFingerprint(b)
	return errA != nil || errB != nil || fa != fb
}

// sameConnections — у лент те же подключения (nativev1.Fingerprint: без порядка нод и отметок выбора); отпечаток не
// считается — «другие» (туннель перестраивается).
func sameConnections(a, b []byte) bool {
	fa, errA := nativev1.Fingerprint(a)
	fb, errB := nativev1.Fingerprint(b)
	return errA == nil && errB == nil && fa == fb
}

// feedArrived — новая лента от панели (feed.refresh, feed.start) уже сохранена: VPN отключён или в отказе — она в
// состоянии для экранов (adoptIdle); отключается — её возьмёт следующее подключение; подключён — её применяет операция
// автомата applyFeed; подключается, проверяет или переподключается — applyFeed встаёт в очередь за идущей операцией
// (лента применится, когда VPN подключится), а если в ней другие настройки — интерфейсу сразу pending.
func (m *Machine) feedArrived(body []byte) {
	st := m.Status().State
	switch st {
	case StateDisconnected, StateFailed:
		m.adoptIdle(body)
		return
	case StateDisconnecting:
		m.log.Log(engine.LevelInfo, "new feed while disconnecting: saved, the next connect uses it")
		return
	}
	m.mu.Lock()
	running := m.feed
	m.pendingFeed = body
	queued := m.applyQueued
	m.applyQueued = true
	m.mu.Unlock()
	if st != StateConnected {
		m.log.Log(engine.LevelInfo, fmt.Sprintf("new feed while %s: applied once connected", st))
		if settingsDiffer(running, body) {
			m.mu.Lock()
			m.applyWait = true
			m.mu.Unlock()
			m.reportApply(ApplyPending, "", st)
		}
	}
	if queued {
		return
	}
	if err := m.post(m.applyFeed); err != nil {
		m.mu.Lock()
		m.applyQueued, m.pendingFeed = false, nil
		wait := m.applyWait
		m.applyWait = false
		m.mu.Unlock()
		m.log.Log(engine.LevelError, "new feed is not applied now ("+redact.Line(err.Error())+"): the running tunnel keeps "+
			"its feed, the next connect uses the new one")
		if wait || settingsDiffer(running, body) {
			m.reportApply(ApplyFailed, coreerr.InternalError, st)
		}
	}
}

// applyFeed — операция автомата: новейшая лента из feedArrived при подключённом VPN.
//   - Те же подключения (nativev1.Fingerprint) и текущий вариант под выбором — туннель остаётся.
//   - Те же подключения, выбор другой (сменили место или протокол) — подбор под новый выбор без перезапуска туннеля.
//   - Другие подключения или настройки (маршруты, «Доступ к локальной сети», сайты мимо VPN) — туннель заново на новой
//     ленте тем же путём, что подключение (runner.Start): kill switch сначала «держать» по новой ленте (без TUN, локальная
//     сеть и сети мимо VPN — уже новые), затем прежний туннель закрывается, новый поднимается, kill switch пускает его
//     TUN и адреса его нод; замер, как при подключении. Мимо туннеля в это время ничего не уходит. Текущий вариант — первым,
//     если он под выбором новой ленты.
//
// Не вышло — отказ по правилам автомата: VPN был подключён и пользователь его не отключал — kill switch держит
// (connection_lost), итог — failed с кодом. «Отключить» во время применения прерывает его (итог — у disconnect).
func (m *Machine) applyFeed(ctx context.Context) {
	m.mu.Lock()
	body, running, wait := m.pendingFeed, m.feed, m.applyWait
	m.pendingFeed, m.applyQueued, m.applyWait = nil, false, false
	m.mu.Unlock()
	if body == nil {
		return
	}
	st := m.Status()
	settings := wait || settingsDiffer(running, body)
	if st.State != StateConnected {
		// Подключение не удалось или VPN отключают, пока лента ждала: она сохранена, её возьмёт следующее подключение.
		m.adoptIdle(body)
		m.log.Log(engine.LevelInfo, fmt.Sprintf("new feed: the vpn is %s now, the next connect uses it", st.State))
		return
	}
	v, err := inspect(body)
	if err != nil {
		// VPN работает дальше на прежней ленте. Итога failed интерфейсу нет: его текст — «VPN отключён», а VPN подключён;
		// строки для «работает на прежних настройках» в словарях интерфейса нет (ARB — экспорт VPN-system), это в плане
		// (docs/08, «Служба: автомат»). Отказ — строкой warn с кодом.
		code := cmpOr(Code(err), coreerr.InternalError)
		m.log.Log(engine.LevelWarn, fmt.Sprintf("device settings not applied: the new feed is not readable by the service (%s), "+
			"the tunnel keeps running on the previous feed (settings changed: %t): %s", code, settings, redact.Line(err.Error())))
		return
	}
	same := sameConnections(running, body)
	chosen := slices.Contains(v.candidates, st.Current)
	m.mu.Lock()
	m.feed, m.view = body, v
	m.mu.Unlock()
	m.set(func(s *Status) {
		s.Variants, s.PlacePinned, s.ProtocolPinned = v.variants, v.placePinned, v.protocolPinned
	})
	if same && chosen {
		m.log.Log(engine.LevelInfo, "new feed with the same connections: the connection stays")
		if settings {
			m.reportApply(ApplyApplied, "", st.State)
		}
		return
	}
	since := time.UnixMilli(st.ConnectedSinceMillis)
	if len(v.candidates) == 0 {
		err := coreerr.New(coreerr.NoUsableEndpoint, "new feed: no endpoint of the device choice can start in this build")
		m.fail(ctx, err, true)
		if settings {
			m.reportApply(ApplyFailed, coreerr.NoUsableEndpoint, st.State)
		}
		return
	}
	m.set(func(s *Status) { s.State = StateReconnecting })
	var key string
	if same {
		m.log.Log(engine.LevelInfo, "device choice changed in the feed: choosing a variant of the new choice without restarting the tunnel")
		key, err = m.selectChoice(ctx, v)
	} else {
		order := v
		if chosen {
			order.candidates = append([]string{st.Current}, without(v.candidates, st.Current)...)
		}
		m.log.Log(engine.LevelInfo, fmt.Sprintf("new feed with other connections: starting the tunnel on it with %s (the kill "+
			"switch holds during the swap, nothing goes outside the tunnel)", order.candidates[0]))
		key, err = m.startAndProbe(ctx, body, order)
	}
	if err == nil {
		m.log.Log(engine.LevelInfo, "new feed applied: connected through "+key)
		m.connected(key, since)
		if settings {
			m.reportApply(ApplyApplied, "", st.State)
		}
		return
	}
	if ctx.Err() != nil {
		m.log.Log(engine.LevelInfo, "new feed: applying it was interrupted (disconnect)")
		return
	}
	m.fail(ctx, err, true)
	if settings {
		m.reportApply(ApplyFailed, cmpOr(Code(err), coreerr.InternalError), st.State)
	}
}

// selectChoice — подбор под новый выбор в работающем туннеле: первый кандидат выбора, затем остальные (смена входа без
// закрытия TUN).
func (m *Machine) selectChoice(ctx context.Context, v feedView) (string, error) {
	first := v.candidates[0]
	if err := m.run.Select(first); err != nil {
		return "", err
	}
	m.set(func(s *Status) { s.State = StateProbing })
	return m.probeCandidates(ctx, v, first)
}
