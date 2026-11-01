package winsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// ServiceLog — журнал службы для log.read и log.retention (FileLog).
type ServiceLog interface {
	Lines(maxBytes int) ([]string, error)
	SetRetention(days int) (bool, error)
	Retention() int
}

// methodDeps — что нужно командам канала: автомат VPN, ключ WireGuard, владелец устройства, идентификатор устройства и
// журнал службы.
type methodDeps struct {
	machine *service.Machine
	keys    *service.WGKeys
	owner   *Owner
	ids     *DeviceIDs
	logs    ServiceLog
	store   service.Store
	feeds   StartFeedKeys
	log     engine.Logger
}

// registerMethods — команды канала (contract/ipc): connect, disconnect, device.set, device.clear, wg.key (W1),
// device.id, feed.state, feed.refresh, log.read, log.retention, feed.start (W2). Кто может их вызывать — Owner (Server
// проверяет до обработчика).
func registerMethods(srv *Server, d methodDeps) {
	ok := struct{}{}
	m := d.machine
	srv.Handle(MethodConnect, func(context.Context, json.RawMessage) (any, error) { return ok, m.Connect() })
	srv.Handle(MethodDisconnect, func(ctx context.Context, _ json.RawMessage) (any, error) {
		c, has := CallerFrom(ctx)
		if !has {
			return nil, errors.New("disconnect without a caller")
		}
		if d.owner.Relation(c) != OwnerOther {
			return ok, m.Disconnect()
		}
		// Не владелец: Owner.Allow пропустил disconnect, потому что kill switch держал без туннеля; здесь — проверка ещё
		// раз вместе с отключением (DisconnectWhileHolding), чтобы не отключить туннель, который уже поднялся.
		done, err := m.DisconnectWhileHolding()
		if err != nil {
			return nil, err
		}
		if !done {
			d.log.Log(engine.LevelWarn, fmt.Sprintf("ipc: disconnect refused for the user of session %d: the kill switch "+
				"no longer holds without a tunnel, the device belongs to another windows user", c.Session))
			return nil, errorf(CodeNotOwner, "the vpn of this computer is controlled by another windows user")
		}
		d.log.Log(engine.LevelWarn, fmt.Sprintf("ipc: disconnect by the user of session %d, not the device owner: the kill "+
			"switch held the internet of this computer without a tunnel", c.Session))
		return ok, nil
	})
	srv.Handle(MethodDeviceSet, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var p DeviceSetParams
		if err := strictDecode(raw, &p); err != nil {
			return nil, errorf(CodeFrameInvalid, "device.set params: %v", err)
		}
		src := service.Source{FeedURL: p.FeedURL}
		if err := src.Validate(); err != nil {
			return nil, err
		}
		c, has := CallerFrom(ctx)
		if !has {
			return nil, errors.New("device.set without a caller")
		}
		// Сначала владелец, затем адрес: устройство без владельца не остаётся. Адрес не сохранился — новый владелец снимается.
		claimed, err := d.owner.Claim(c)
		if err != nil {
			return nil, err
		}
		if err := m.SetSource(src); err != nil {
			if claimed {
				if rerr := d.owner.Release("the device feed url was not saved"); rerr != nil {
					d.log.Log(engine.LevelError, "device owner is not cleared after a failed device.set: "+redact.Line(rerr.Error()))
				}
			}
			return nil, err
		}
		return ok, nil
	})
	srv.Handle(MethodDeviceClear, func(context.Context, json.RawMessage) (any, error) {
		if err := m.ClearSource(); err != nil {
			return nil, err
		}
		if err := d.owner.Release("device.clear"); err != nil {
			return nil, err
		}
		// Владельца больше нет: подписчикам — состояние с новым owner сразу, а не со следующим событием автомата.
		if err := srv.PublishStatus(m.Status()); err != nil {
			d.log.Log(engine.LevelError, "events: "+err.Error())
		}
		return ok, nil
	})
	srv.Handle(MethodWGKey, func(_ context.Context, raw json.RawMessage) (any, error) {
		var p WGKeyParams
		if err := strictDecode(raw, &p); err != nil {
			return nil, errorf(CodeFrameInvalid, "wg.key params: %v", err)
		}
		pub, err := d.keys.Public(p.Rotate)
		if err != nil {
			return nil, err
		}
		return WGKeyResult{PublicKey: pub}, nil
	})
	srv.Handle(MethodDeviceID, func(context.Context, json.RawMessage) (any, error) { return d.ids.Get() })
	srv.Handle(MethodFeedState, func(context.Context, json.RawMessage) (any, error) { return m.Feed(), nil })
	srv.Handle(MethodFeedRefresh, func(ctx context.Context, _ json.RawMessage) (any, error) { return m.RefreshFeed(ctx) })
	srv.Handle(MethodLogRead, func(context.Context, json.RawMessage) (any, error) {
		lines, err := d.logs.Lines(LogReadMax)
		if err != nil {
			return nil, err
		}
		return LogResult{Lines: lines}, nil
	})
	srv.Handle(MethodLogRetention, func(_ context.Context, raw json.RawMessage) (any, error) {
		var p LogRetentionParams
		if err := strictDecode(raw, &p); err != nil {
			return nil, errorf(CodeFrameInvalid, "log.retention params: %v", err)
		}
		if !ValidLogRetention(p.Days) {
			return nil, errorf(CodeFrameInvalid, "log.retention days %d: not one of %v", p.Days, LogRetentionChoices)
		}
		// Сначала запись (срок переживает перезапуск службы), затем журнал. Тот же срок, уже записанный, — без записи.
		saved := LoadLogRetention(d.store)
		if saved.From != "the saved setting" || saved.Days != p.Days {
			if err := SaveLogRetention(d.store, p.Days); err != nil {
				return nil, err
			}
		}
		changed, err := d.logs.SetRetention(p.Days)
		if err != nil {
			return nil, err
		}
		return LogRetentionResult{Days: d.logs.Retention(), Changed: changed}, nil
	})
	srv.Handle(MethodFeedStart, func(_ context.Context, raw json.RawMessage) (any, error) {
		var p FeedStartParams
		if err := strictDecode(raw, &p); err != nil {
			return nil, errorf(CodeFrameInvalid, "feed.start params: %v", err)
		}
		return adoptStartFeed(m, d.feeds, p, time.Now(), d.log)
	})
}
