package winsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Владелец устройства (решение владельца 30.10.2026: одно устройство Tayra на компьютер, один владелец-пользователь;
// docs/08, «Владелец устройства и другие пользователи Windows»). Владелец — пользователь Windows, который передал службе
// устройство (device.set). Пока он есть, VPN управляет только он: другой интерактивный пользователь этого компьютера
// видит состояние (status, событие status), но не подключает, не отключает, не меняет и не удаляет устройство и не
// получает его ленту, ключ, идентификатор и журнал службы — отказ CodeNotOwner. Владельца нет (устройства нет) —
// устройство передаёт любой принятый клиент и становится владельцем. Команда администратора (tayra-service.exe с
// повышением) — администратор компьютера: ему можно всё (он и так может остановить или удалить службу), каждое его
// действие над VPN чужого владельца — строкой журнала.
//
// Исключение (решение владельца 01.11.2026): пока kill switch держит без туннеля (kill_switch: holding — VPN владельца
// оставил компьютер без интернета), другой пользователь может «Отключить» (disconnect) — и только его. В остальных
// состояниях disconnect ему — тоже vpn_not_owner. Каждое такое отключение — строка журнала с номером сессии, без SID
// (methods.go).

// Кем вызывающий приходится владельцу (поле owner ответа status).
const (
	// OwnerNone — владельца нет: устройство службе ещё не передано (или удалено).
	OwnerNone = "none"
	// OwnerSelf — вызывающий и есть владелец (или это команда администратора).
	OwnerSelf = "self"
	// OwnerOther — VPN этого компьютера настроил другой пользователь Windows.
	OwnerOther = "other"
)

// OwnerRelations — значения поля owner (сверка со схемой канала).
var OwnerRelations = []string{OwnerNone, OwnerSelf, OwnerOther}

// StoreOwner — запись владельца в state\ (DPAPI): SID пользователя и когда он передал устройство.
const StoreOwner = "owner"

// ownerOnly — методы, которые при наличии владельца вызывает только он: управление VPN, устройство и всё, что от него
// (лента, ключ, идентификатор, журнал службы). hello и status — всем принятым клиентам.
var ownerOnly = map[string]bool{
	MethodConnect: true, MethodDisconnect: true, MethodDeviceSet: true, MethodDeviceClear: true, MethodWGKey: true,
	MethodDeviceID: true, MethodFeedState: true, MethodFeedRefresh: true, MethodLogRead: true, MethodLogRetention: true,
	MethodFeedStart: true, MethodBootConnect: true,
	// Обновление программы компьютера (W4): при владельце — только он, как остальное управление; без владельца — любой
	// принятый клиент (как device.set). Администратор компьютера может и сам запустить установщик.
	MethodUpdateCheck: true, MethodUpdateInstall: true, MethodUpdateCancel: true, MethodUpdateState: true,
}

// Owner — владелец устройства у службы. Запись не читается (DPAPI отказал, файл испорчен) — владелец «неизвестен»:
// управлять VPN не может никто, кроме команды администратора (tayra-service.exe clear-device снимает запись), и это
// строка журнала при запуске — закрыто, а не открыто всем.
type Owner struct {
	store service.Store
	log   engine.Logger
	// killSwitch — состояние kill switch автомата (service.Status.KillSwitch) для исключения «Отключить, пока kill switch
	// держит»; задаёт служба (WatchKillSwitch). Не задано — исключения нет: disconnect другому пользователю — отказ.
	killSwitch func() string

	mu     sync.Mutex
	sid    string
	broken bool
}

type ownerRecord struct {
	SID     string `json:"sid"`
	SetAtMS int64  `json:"set_at_ms"`
}

// NewOwner — владелец из state\owner.
func NewOwner(store service.Store, log engine.Logger) *Owner {
	o := &Owner{store: store, log: log}
	b, err := store.Load(StoreOwner)
	switch {
	case errors.Is(err, os.ErrNotExist):
		log.Log(engine.LevelInfo, "device owner: none (no device passed to the service yet)")
	case err != nil:
		o.broken = true
		log.Log(engine.LevelError, "device owner record is not readable: nobody but the admin tool controls the vpn "+
			"until `tayra-service.exe clear-device`: "+redact.Line(err.Error()))
	default:
		var r ownerRecord
		if err := json.Unmarshal(b, &r); err != nil || r.SID == "" {
			o.broken = true
			log.Log(engine.LevelError, "device owner record is damaged: nobody but the admin tool controls the vpn until "+
				"`tayra-service.exe clear-device`")
			break
		}
		o.sid = r.SID
		log.Log(engine.LevelInfo, fmt.Sprintf("device owner: set %s", time.UnixMilli(r.SetAtMS).UTC().Format(time.RFC3339)))
	}
	return o
}

// WatchKillSwitch — откуда брать состояние kill switch (автомат службы); до вызова исключения для disconnect нет.
func (o *Owner) WatchKillSwitch(f func() string) {
	o.mu.Lock()
	o.killSwitch = f
	o.mu.Unlock()
}

// HoldingWithoutTunnel — kill switch держит без туннеля (исключение для disconnect другого пользователя).
func (o *Owner) HoldingWithoutTunnel() bool {
	o.mu.Lock()
	f := o.killSwitch
	o.mu.Unlock()
	return f != nil && f() == service.KillSwitchHolding
}

// Relation — кем вызывающий приходится владельцу. Команда администратора — self: ей можно всё.
func (o *Owner) Relation(c Caller) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case c.Tool:
		return OwnerSelf
	case o.broken:
		return OwnerOther
	case o.sid == "":
		return OwnerNone
	case o.sid == c.User:
		return OwnerSelf
	}
	return OwnerOther
}

// Allow — может ли вызывающий метод method: nil или *Error с CodeNotOwner. Отказ и действие администратора над чужим
// устройством — строка журнала (номер сессии, без SID).
func (o *Owner) Allow(c Caller, method string) error {
	if !ownerOnly[method] {
		return nil
	}
	o.mu.Lock()
	other := o.broken || (o.sid != "" && o.sid != c.User)
	o.mu.Unlock()
	if !other {
		return nil
	}
	if c.Tool {
		o.log.Log(engine.LevelWarn, fmt.Sprintf("admin tool (session %d): %s on the vpn of another windows user", c.Session, method))
		return nil
	}
	if method == MethodDisconnect && o.HoldingWithoutTunnel() {
		// Исключение: обработчик disconnect проверяет состояние ещё раз вместе с отключением и пишет строку журнала.
		return nil
	}
	o.log.Log(engine.LevelWarn, fmt.Sprintf("ipc: %s refused for the user of session %d: the device belongs to another windows user",
		method, c.Session))
	return errorf(CodeNotOwner, "the vpn of this computer is controlled by another windows user")
}

// Claim — вызывающий передал устройство (device.set): он владелец. Прежний владелец — тот же пользователь или его не
// было; другой — только у команды администратора (Allow), и это строка журнала. Запись не сохранилась — ошибка:
// устройство без владельца не остаётся.
func (o *Owner) Claim(c Caller) (claimed bool, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.sid == c.User && !o.broken {
		return false, nil
	}
	b, err := json.Marshal(ownerRecord{SID: c.User, SetAtMS: time.Now().UnixMilli()})
	if err != nil {
		return false, fmt.Errorf("encode the device owner: %w", err)
	}
	if err := o.store.Save(StoreOwner, b); err != nil {
		return false, fmt.Errorf("save the device owner: %w", err)
	}
	prev := map[bool]string{true: "replacing another windows user (admin tool)", false: "no owner before"}[o.sid != "" || o.broken]
	o.sid, o.broken = c.User, false
	o.log.Log(engine.LevelInfo, fmt.Sprintf("device owner set: the user of session %d (%s)", c.Session, prev))
	return true, nil
}

// Release — устройство удалено (device.clear) или его передача не удалась: владельца нет.
func (o *Owner) Release(why string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.store.Delete(StoreOwner); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the device owner: %w", err)
	}
	o.sid, o.broken = "", false
	o.log.Log(engine.LevelInfo, "device owner cleared: "+why)
	return nil
}
