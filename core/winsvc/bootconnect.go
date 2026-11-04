package winsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// «Подключать VPN при включении компьютера» (решение владельца 02.11.2026; docs/07, «Подключение при включении
// компьютера»; docs/08, «Трей, автозапуск и уведомления (W3)») — та же локальная настройка vpn_connect_on_boot, что
// «Подключаться при включении телефона» на Android. Интерфейс владельца устройства передаёт её службе методом
// boot.connect, служба хранит её в state\boot_connect и сама подключает VPN при первом своём запуске после включения
// Windows — без интерфейса и без входа пользователя в Windows. Интернет при этом закрыт с первого действия службы до
// подключения, отказ его не снимает — служба пробует снова (решение владельца 03.11.2026; service.Machine.HoldAtBoot).
// Настройка не зависит от «Запускать Tayra при входе в Windows» (автозапуск интерфейса, HKCU\…\Run): одна не меняет
// другую.

// StoreBootConnect — запись настройки в state\ (под DPAPI, как остальные записи службы).
const StoreBootConnect = "boot_connect"

// StoreBootConnectLastGood — последняя исправная копия той же записи (решение владельца 03.11.2026, аудит D1): основная
// запись не читается или испорчена — служба берёт значение отсюда, а не «выключено». Пишется вместе с основной.
const StoreBootConnectLastGood = "boot_connect_last_good"

// DefaultBootConnect — значение, пока приложение настройку службе не передавало: не подключаться (как у Android:
// включает сам пользователь). Откуда взято значение — строкой журнала при запуске.
const DefaultBootConnect = false

// BootConnectParams — параметры boot.connect.
type BootConnectParams struct {
	// Enabled — vpn_connect_on_boot приложения.
	Enabled bool `json:"enabled"`
}

// BootConnectResult — ответ boot.connect: значение, которое служба хранит теперь, и изменилось ли оно. Problem — запись
// службы была повреждена до этого вызова (причина без путей и ключей), Recovered — тогда значение было взято из
// последней исправной копии; вызов записал настройку заново. Приложение показывает это пользователю (уведомление и
// строка у настройки), а не только пишет в журнал.
type BootConnectResult struct {
	Enabled   bool   `json:"enabled"`
	Changed   bool   `json:"changed"`
	Problem   string `json:"problem,omitempty"`
	Recovered bool   `json:"recovered,omitempty"`
}

// BootConnect — настройка и откуда она взята (для строки журнала при запуске). Problem — основная запись не читается
// или испорчена (причина); Recovered — значение тогда взято из последней исправной копии, иначе — DefaultBootConnect.
type BootConnect struct {
	On        bool
	From      string
	Problem   string
	Recovered bool
}

// bootConnectSaved — From у значения из записи (сравнивает boot.connect: то же значение не перезаписывается).
const bootConnectSaved = "the saved setting"

type bootConnectRecord struct {
	Enabled bool  `json:"enabled"`
	SetAtMS int64 `json:"set_at_ms"`
}

// LoadBootConnect — настройка из state\boot_connect. Ни записи, ни копии — первый запуск: DefaultBootConnect («no
// setting yet, the default»), это не ошибка. Запись не читается, испорчена или пропала при живой копии — повреждение
// (решение владельца 03.11.2026, аудит D1): значение берётся из последней исправной копии (StoreBootConnectLastGood);
// испорчена и она — DefaultBootConnect. В обоих случаях Problem не пуст: служба пишет строку warn при запуске, а
// приложение при следующем boot.connect получает problem, показывает предупреждение и записывает настройку заново.
func LoadBootConnect(store service.Store) BootConnect {
	main, mainErr := readBootConnect(store, StoreBootConnect)
	if mainErr == nil {
		return BootConnect{On: main.Enabled, From: bootConnectSaved}
	}
	copyRec, copyErr := readBootConnect(store, StoreBootConnectLastGood)
	if errors.Is(mainErr, os.ErrNotExist) && errors.Is(copyErr, os.ErrNotExist) {
		return BootConnect{On: DefaultBootConnect, From: "no setting yet, the default"}
	}
	problem := "the saved setting " + bootConnectErrText(mainErr)
	if copyErr == nil {
		return BootConnect{On: copyRec.Enabled, From: "the last good copy (" + problem + ")", Problem: problem,
			Recovered: true}
	}
	problem += "; the last good copy " + bootConnectErrText(copyErr)
	return BootConnect{On: DefaultBootConnect, From: "the default (" + problem + ")", Problem: problem}
}

// readBootConnect — запись [name]: нет — os.ErrNotExist, не читается — ошибка хранилища, не JSON — errBootConnectDamaged.
func readBootConnect(store service.Store, name string) (bootConnectRecord, error) {
	var r bootConnectRecord
	b, err := store.Load(name)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, errBootConnectDamaged
	}
	return r, nil
}

var errBootConnectDamaged = errors.New("damaged")

// bootConnectErrText — причина для строки журнала и problem: без путей и ключей (redact.Line).
func bootConnectErrText(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "is missing"
	case errors.Is(err, errBootConnectDamaged):
		return "is damaged"
	}
	return "is not readable (" + redact.Line(err.Error()) + ")"
}

// SaveBootConnect — настройка в state\boot_connect и её исправная копия (StoreBootConnectLastGood): сначала основная
// запись, затем копия — сбой посередине оставляет хотя бы одну верную.
func SaveBootConnect(store service.Store, on bool) error {
	b, err := json.Marshal(bootConnectRecord{Enabled: on, SetAtMS: time.Now().UnixMilli()})
	if err != nil {
		return fmt.Errorf("encode connect at windows start: %w", err)
	}
	if err := store.Save(StoreBootConnect, b); err != nil {
		return fmt.Errorf("save connect at windows start: %w", err)
	}
	if err := store.Save(StoreBootConnectLastGood, b); err != nil {
		return fmt.Errorf("save the last good copy of connect at windows start: %w", err)
	}
	return nil
}

// setBootConnect — обработчик boot.connect: запись (то же значение, уже записанное, — без записи) и строка журнала.
func setBootConnect(store service.Store, p BootConnectParams, log engine.Logger) (BootConnectResult, error) {
	saved := LoadBootConnect(store)
	if saved.From == bootConnectSaved && saved.On == p.Enabled {
		return BootConnectResult{Enabled: p.Enabled, Changed: false}, nil
	}
	if err := SaveBootConnect(store, p.Enabled); err != nil {
		return BootConnectResult{}, err
	}
	level := engine.LevelInfo
	if saved.Problem != "" {
		level = engine.LevelWarn
	}
	log.Log(level, fmt.Sprintf("connect at windows start: vpn_connect_on_boot=%t from the app (was %t from %s)",
		p.Enabled, saved.On, saved.From))
	return BootConnectResult{Enabled: p.Enabled, Changed: saved.On != p.Enabled, Problem: saved.Problem,
		Recovered: saved.Recovered}, nil
}

// BootConnectAtStart — подключать ли VPN при этом запуске службы и строка журнала о решении (пишется всегда, с уровнем):
// подключать — только служба под SCM (не --console), настройка включена и это первый запуск службы после включения
// Windows (firstInBoot: метка BootMark ещё не стояла, bootmark_windows.go). Перезапуск службы в ту же загрузку Windows
// (сбой, «Перезапустить» в «Службах», обновление) VPN сам не подключает: после сбоя с подключённым VPN его и так
// подключает сверка kill switch (service.Machine.Restore), а остановленный пользователем VPN не должен включаться сам.
// Не удалось узнать, первый ли это запуск (bootErr), — не подключать (строка warn): лучше не подключиться, чем
// подключаться при каждом перезапуске службы.
func BootConnectAtStart(bc BootConnect, firstInBoot bool, bootErr error, console bool) (connect bool, level, line string) {
	setting := fmt.Sprintf("vpn_connect_on_boot=%t from %s", bc.On, bc.From)
	// Повреждённая запись — строка warn при любом исходе: значение взято из копии или по умолчанию.
	info := engine.LevelInfo
	if bc.Problem != "" {
		info = engine.LevelWarn
	}
	switch {
	case console:
		return false, info, "connect at windows start: not in console mode (" + setting + ")"
	case !bc.On:
		return false, info, "connect at windows start: off (" + setting + ")"
	case bootErr != nil:
		return false, engine.LevelWarn, "connect at windows start: on (" + setting + "), but whether this is the first " +
			"service start since windows started is unknown (" + redact.Line(bootErr.Error()) + "): not connecting by itself"
	case !firstInBoot:
		return false, info, "connect at windows start: on (" + setting + "); the service already ran since " +
			"windows started (a restart of the service): not connecting by itself"
	}
	return true, info, "connect at windows start: on (" + setting + "), the first service start since " +
		"windows started: connecting"
}
