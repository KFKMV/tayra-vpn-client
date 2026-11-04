package winsvc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/engine"
)

// TestBootConnectMethod — boot.connect (решение 02.11.2026): только владелец устройства; значение — в state\ и
// переживает перезапуск службы; то же значение не перезаписывается; без записи — «не подключать» с причиной.
func TestBootConnectMethod(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	if got := LoadBootConnect(r.store); got.On != DefaultBootConnect || got.From != "no setting yet, the default" {
		t.Fatalf("no record: %+v", got)
	}
	a, b := r.client(Caller{User: userOwner, Session: 1}), r.client(Caller{User: userOther, Session: 2})
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/secret/native"}); resp.Error != nil {
		t.Fatalf("device.set: %+v", resp.Error)
	}
	if resp := b.call(MethodBootConnect, BootConnectParams{Enabled: true}); resp.Error == nil || resp.Error.Code != CodeNotOwner {
		t.Fatalf("other user: %+v", resp.Error)
	}
	if got := LoadBootConnect(r.store); got.On {
		t.Fatalf("the other user changed the setting: %+v", got)
	}
	if resp := a.call(MethodBootConnect, map[string]any{"enabled": true, "extra": 1}); resp.Error == nil || resp.Error.Code != CodeFrameInvalid {
		t.Fatalf("unknown field: %+v", resp.Error)
	}
	call := func(on bool) BootConnectResult {
		t.Helper()
		resp := a.call(MethodBootConnect, BootConnectParams{Enabled: on})
		var res BootConnectResult
		if resp.Error != nil || json.Unmarshal(resp.Result, &res) != nil {
			t.Fatalf("boot.connect: %s %+v", resp.Result, resp.Error)
		}
		return res
	}
	if res := call(true); !res.Enabled || !res.Changed {
		t.Fatalf("on: %+v", res)
	}
	if got := LoadBootConnect(r.store); !got.On || got.From != bootConnectSaved {
		t.Fatalf("saved: %+v", got)
	}
	if res := call(true); !res.Enabled || res.Changed {
		t.Fatalf("on again: %+v", res)
	}
	if !strings.Contains(r.log.text(), "connect at windows start: vpn_connect_on_boot=true from the app (was false from no setting yet, the default)") {
		t.Fatalf("log %s", r.log.text())
	}
	if res := call(false); res.Enabled || !res.Changed {
		t.Fatalf("off: %+v", res)
	}
	// Аудит D1 (решение владельца 03.11.2026): испорченная запись — значение из последней исправной копии, а не
	// «выключено»; испорчена и копия — по умолчанию; в обоих случаях problem, и boot.connect записывает заново.
	if res := call(true); !res.Enabled || !res.Changed || res.Problem != "" {
		t.Fatalf("on before damage: %+v", res)
	}
	if err := r.store.Save(StoreBootConnect, []byte(`{"enabled":`)); err != nil {
		t.Fatal(err)
	}
	got := LoadBootConnect(r.store)
	if !got.On || !got.Recovered || !strings.Contains(got.Problem, "the saved setting is damaged") ||
		!strings.Contains(got.From, "the last good copy") {
		t.Fatalf("damaged, copy good: %+v", got)
	}
	at, level, line := BootConnectAtStart(got, true, nil, false)
	if !at || level != engine.LevelWarn || !strings.Contains(line, "the last good copy") {
		t.Fatalf("at start with a recovered setting: %t %s %s", at, level, line)
	}
	if err := r.store.Save(StoreBootConnectLastGood, []byte(`not json`)); err != nil {
		t.Fatal(err)
	}
	got = LoadBootConnect(r.store)
	if got.On != DefaultBootConnect || got.Recovered || !strings.Contains(got.Problem, "the last good copy is damaged") {
		t.Fatalf("both damaged: %+v", got)
	}
	// Приложение передаёт настройку снова: ответ сообщает о повреждении, обе записи исправны.
	res := call(true)
	if !res.Enabled || res.Problem == "" || res.Recovered {
		t.Fatalf("repair: %+v", res)
	}
	if got := LoadBootConnect(r.store); !got.On || got.Problem != "" || got.From != bootConnectSaved {
		t.Fatalf("after repair: %+v", got)
	}
	if !strings.Contains(r.log.text(), "the last good copy is damaged") {
		t.Fatalf("log %s", r.log.text())
	}
	// Основная запись пропала, а копия есть — тоже повреждение, а не первый запуск.
	if err := r.store.Delete(StoreBootConnect); err != nil {
		t.Fatal(err)
	}
	if got := LoadBootConnect(r.store); !got.On || !got.Recovered || !strings.Contains(got.Problem, "is missing") {
		t.Fatalf("main missing, copy good: %+v", got)
	}
}

// TestBootConnectAtStart — подключать только под SCM, с включённой настройкой и при первом запуске службы после
// включения Windows; каждое решение — строка журнала со значением и откуда оно.
func TestBootConnectAtStart(t *testing.T) {
	on := BootConnect{On: true, From: bootConnectSaved}
	off := BootConnect{On: false, From: "no setting yet, the default"}
	for _, c := range []struct {
		name    string
		bc      BootConnect
		first   bool
		err     error
		console bool
		want    bool
		level   string
		line    string
	}{
		{"on, first start", on, true, nil, false, true, engine.LevelInfo, "the first service start since windows started: connecting"},
		{"on, restart", on, false, nil, false, false, engine.LevelInfo, "already ran since windows started"},
		{"off, first start", off, true, nil, false, false, engine.LevelInfo, "off (vpn_connect_on_boot=false from no setting yet, the default)"},
		{"on, console", on, true, nil, true, false, engine.LevelInfo, "not in console mode"},
		{"on, mark unknown", on, true, errors.New("access denied"), false, false, engine.LevelWarn, "is unknown (access denied)"},
	} {
		got, level, line := BootConnectAtStart(c.bc, c.first, c.err, c.console)
		if got != c.want || level != c.level || !strings.Contains(line, c.line) || !strings.HasPrefix(line, "connect at windows start: ") {
			t.Errorf("%s: %t %s %q", c.name, got, level, line)
		}
	}
}
