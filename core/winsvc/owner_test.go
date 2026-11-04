package winsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/service"
)

// fakeLogs — журнал службы для log.read.
type fakeLogs struct{}

func (fakeLogs) Lines(int) ([]string, error) {
	return []string{"2026-11-01T10:00:00.000Z info  service started"}, nil
}

func (fakeLogs) SetRetention(int) (bool, error) { return true, nil }
func (fakeLogs) Retention() int                 { return 0 }

// failStore — хранилище, которое отказывает в записи и чтении (DPAPI сломан).
type failStore struct{ service.MemStore }

func (*failStore) Save(string, []byte) error   { return errors.New("dpapi: access denied") }
func (*failStore) Load(string) ([]byte, error) { return nil, errors.New("dpapi: bad data") }

// TestOwnerPolicy — владелец устройства: без владельца можно всё; device.set делает вызывающего владельцем; другой
// пользователь получает vpn_not_owner на всё, кроме hello и status; команда администратора — всё, со строкой журнала;
// запись владельца переживает перезапуск службы; device.clear снимает владельца; нечитаемая запись — закрыто всем, кроме
// администратора. В журнале — номера сессий, без SID.
func TestOwnerPolicy(t *testing.T) {
	l := &memLog{}
	store := &service.MemStore{}
	o := NewOwner(store, l)
	owner, other, tool := Caller{User: userOwner, Session: 1}, Caller{User: userOther, Session: 2}, Caller{User: userOther, Session: 2, Tool: true}
	for _, c := range []Caller{owner, other} {
		if r := o.Relation(c); r != OwnerNone {
			t.Fatalf("no owner yet: relation %s", r)
		}
		for _, m := range Methods {
			if err := o.Allow(c, m); err != nil {
				t.Fatalf("no owner yet: %s refused: %v", m, err)
			}
		}
	}
	if claimed, err := o.Claim(owner); err != nil || !claimed {
		t.Fatalf("claim: %t, %v", claimed, err)
	}
	if claimed, err := o.Claim(owner); err != nil || claimed {
		t.Fatalf("second claim by the owner: %t, %v", claimed, err)
	}
	if o.Relation(owner) != OwnerSelf || o.Relation(other) != OwnerOther || o.Relation(tool) != OwnerSelf {
		t.Fatalf("relations %s %s %s", o.Relation(owner), o.Relation(other), o.Relation(tool))
	}
	for _, m := range Methods {
		free := m == MethodHello || m == MethodStatus
		err := o.Allow(other, m)
		if free && err != nil {
			t.Errorf("%s refused to another user: %v", m, err)
		}
		if !free && errCode(err) != CodeNotOwner {
			t.Errorf("%s for another user: %v, want %s", m, err, CodeNotOwner)
		}
		if err := o.Allow(owner, m); err != nil {
			t.Errorf("%s refused to the owner: %v", m, err)
		}
		if err := o.Allow(tool, m); err != nil {
			t.Errorf("%s refused to the admin tool: %v", m, err)
		}
	}
	text := l.text()
	if !strings.Contains(text, "connect refused for the user of session 2") || !strings.Contains(text, "admin tool (session 2): connect") {
		t.Errorf("log: %s", text)
	}
	if strings.Contains(text, "S-1-5-21") {
		t.Errorf("the log has a SID: %s", text)
	}
	// Kill switch держит без туннеля: другому — disconnect (и только он); не держит — снова отказ.
	ks := service.KillSwitchHolding
	o.WatchKillSwitch(func() string { return ks })
	for _, m := range Methods {
		err := o.Allow(other, m)
		free := m == MethodHello || m == MethodStatus || m == MethodDisconnect
		if free != (err == nil) {
			t.Errorf("%s for another user while holding: %v", m, err)
		}
	}
	ks = service.KillSwitchOn
	if errCode(o.Allow(other, MethodDisconnect)) != CodeNotOwner {
		t.Error("disconnect for another user with a working tunnel is allowed")
	}
	// Перезапуск службы: владелец — из записи.
	o2 := NewOwner(store, l)
	if o2.Relation(owner) != OwnerSelf || o2.Relation(other) != OwnerOther {
		t.Fatal("owner is not kept across a service restart")
	}
	if err := o2.Release("device.clear"); err != nil {
		t.Fatal(err)
	}
	if o2.Relation(other) != OwnerNone || o2.Allow(other, MethodConnect) != nil {
		t.Fatal("owner is not cleared")
	}
	if _, err := store.Load(StoreOwner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner record after release: %v", err)
	}
	// Запись не читается — закрыто всем, кроме администратора; администратор снимает её clear-device.
	bad := &service.MemStore{}
	if err := bad.Save(StoreOwner, []byte("not json")); err != nil {
		t.Fatal(err)
	}
	ob := NewOwner(bad, l)
	if ob.Relation(owner) != OwnerOther || errCode(ob.Allow(owner, MethodConnect)) != CodeNotOwner || ob.Allow(tool, MethodDeviceClear) != nil {
		t.Fatal("damaged owner record is not closed to everybody but the admin tool")
	}
	if !strings.Contains(l.text(), "device owner record is damaged") {
		t.Errorf("damaged record is not logged: %s", l.text())
	}
	// Владельца не сохранить — Claim отказывает, владельцем никто не становится.
	of := NewOwner(&failStore{}, l)
	if _, err := of.Claim(owner); err == nil {
		t.Fatal("claim without a store succeeded")
	}
}

// ownerRig — сервер с автоматом, владельцем и всеми методами канала (как служба), клиенты — разными пользователями.
type ownerRig struct {
	t     *testing.T
	s     *Server
	m     *service.Machine
	store *service.MemStore
	log   *memLog
	owner *Owner
}

func newOwnerRig(t *testing.T, feeds service.FeedFetcher) *ownerRig {
	t.Helper()
	return newOwnerRigRun(t, feeds, methodsRunner{})
}

// newOwnerRigRun — ownerRig с туннелем run (kill switch и его остатки от прошлого запуска — у run).
func newOwnerRigRun(t *testing.T, feeds service.FeedFetcher, run service.Runner) *ownerRig {
	t.Helper()
	l := &memLog{}
	store := &service.MemStore{}
	owner := NewOwner(store, l)
	s, err := NewServer(ServerOptions{Log: l, Build: "test-build", HelloTimeout: time.Second, Access: owner})
	if err != nil {
		t.Fatal(err)
	}
	m := service.New(service.Defaults(), l, store, feeds, run, func(st service.Status) {
		if err := s.PublishStatus(st); err != nil {
			t.Errorf("publish: %v", err)
		}
	})
	s.SetVPN(m.Status)
	owner.WatchKillSwitch(func() string { return m.Status().KillSwitch })
	registerMethods(s, methodDeps{machine: m, keys: service.NewWGKeys(store, l), owner: owner,
		ids: NewDeviceIDs(store, l, func() (string, error) { return "LENOVO 20XW", nil }), logs: fakeLogs{}, store: store,
		feeds: testFeedKeys, log: l})
	go m.Run()
	t.Cleanup(m.Close)
	return &ownerRig{t: t, s: s, m: m, store: store, log: l, owner: owner}
}

func (r *ownerRig) client(c Caller) *client {
	r.t.Helper()
	cl, _ := serveCmd(r.t, r.s, acceptAs(c))
	cl.hello()
	return cl
}

func statusOf(t *testing.T, r Response) Status {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("status: %+v", r.Error)
	}
	var st Status
	if err := json.Unmarshal(r.Result, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// feedOnce — лента для feed.refresh: образец contract/native-v1.
type feedOnce struct{ body []byte }

func (f feedOnce) Fetch(context.Context, service.Source, string) ([]byte, string, error) {
	return f.body, `"e1"`, nil
}

func sampleFeed(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-awg-peer.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSecondWindowsUser — второй пользователь Windows не управляет VPN владельца (критерий приёмки W2): после device.set
// владельцем status у второго — owner «other», connect, disconnect, device.set, device.clear, wg.key, device.id,
// feed.state, feed.refresh, log.read — vpn_not_owner; у владельца всё работает, лента для экранов приходит телом;
// команда администратора может всё; device.clear владельцем освобождает компьютер для второго.
func TestSecondWindowsUser(t *testing.T) {
	feed := sampleFeed(t)
	r := newOwnerRig(t, feedOnce{body: feed})
	owner, other := Caller{User: userOwner, Session: 1}, Caller{User: userOther, Session: 2}
	a, b := r.client(owner), r.client(other)
	if st := statusOf(t, a.call(MethodStatus, nil)); st.Owner != OwnerNone {
		t.Fatalf("before device.set: owner %s", st.Owner)
	}
	if r := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/secret/native"}); r.Error != nil {
		t.Fatalf("device.set by the owner: %+v", r.Error)
	}
	if st := statusOf(t, a.call(MethodStatus, nil)); st.Owner != OwnerSelf || !st.FeedSource {
		t.Fatalf("owner status: %+v", st)
	}
	st := statusOf(t, b.call(MethodStatus, nil))
	if st.Owner != OwnerOther || !st.FeedSource {
		t.Fatalf("other user status: owner %s, feed source %t", st.Owner, st.FeedSource)
	}
	for _, call := range []struct {
		method string
		params any
	}{
		{MethodConnect, nil}, {MethodDisconnect, nil}, {MethodDeviceClear, nil}, {MethodWGKey, WGKeyParams{}},
		{MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/mine/native"}}, {MethodDeviceID, nil},
		{MethodFeedState, nil}, {MethodFeedRefresh, nil}, {MethodLogRead, nil},
	} {
		resp := b.call(call.method, call.params)
		if resp.Error == nil || resp.Error.Code != CodeNotOwner {
			t.Errorf("%s by the other user: %s %+v", call.method, resp.Result, resp.Error)
		}
	}
	if !r.m.Status().FeedSource {
		t.Fatal("the other user changed the device")
	}
	// Владелец: идентификатор устройства, лента для экранов, журнал службы.
	resp := a.call(MethodDeviceID, nil)
	var id DeviceIDResult
	if resp.Error != nil || json.Unmarshal(resp.Result, &id) != nil || !deviceIDRe.MatchString(id.DeviceID) || id.Model != "LENOVO 20XW" {
		t.Fatalf("device.id: %s %+v", resp.Result, resp.Error)
	}
	resp = a.call(MethodFeedRefresh, nil)
	var fv service.FeedView
	if resp.Error != nil || json.Unmarshal(resp.Result, &fv) != nil || string(fv.Body) != string(feed) || fv.ETag != `"e1"` || fv.FromCache {
		t.Fatalf("feed.refresh: %+v %+v", fv.ErrorCode, resp.Error)
	}
	if !strings.Contains(string(resp.Result), `"body":"`) {
		t.Fatalf("feed body is not base64 in json: %.80s", resp.Result)
	}
	if st := statusOf(t, a.call(MethodStatus, nil)); st.FeedRev != 1 || strings.Contains(string(a.call(MethodStatus, nil).Result), "secret") {
		t.Fatalf("feed_rev after a new feed: %d", st.FeedRev)
	}
	// Сохранённая лента — та же (служба хранит её внутри JSON записи: без пробелов между лексемами).
	resp = a.call(MethodFeedState, nil)
	var saved service.FeedView
	var compact bytes.Buffer
	if err := json.Compact(&compact, feed); err != nil {
		t.Fatal(err)
	}
	if resp.Error != nil || json.Unmarshal(resp.Result, &saved) != nil || string(saved.Body) != compact.String() || saved.ETag != `"e1"` {
		t.Fatalf("feed.state: %+v", resp.Error)
	}
	resp = a.call(MethodLogRead, nil)
	var lr LogResult
	if resp.Error != nil || json.Unmarshal(resp.Result, &lr) != nil || len(lr.Lines) != 1 {
		t.Fatalf("log.read: %s %+v", resp.Result, resp.Error)
	}
	// Администратор компьютера — может всё (и это видно в журнале).
	adm := r.client(Caller{User: userOther, Session: 2, Tool: true})
	if resp := adm.call(MethodWGKey, WGKeyParams{}); resp.Error != nil {
		t.Fatalf("admin tool wg.key: %+v", resp.Error)
	}
	if !strings.Contains(r.log.text(), "admin tool (session 2): wg.key on the vpn of another windows user") {
		t.Errorf("admin action is not logged: %s", r.log.text())
	}
	// Владелец выходит (device.clear) — компьютер свободен: второй пользователь передаёт своё устройство.
	if resp := a.call(MethodDeviceClear, nil); resp.Error != nil {
		t.Fatalf("device.clear by the owner: %+v", resp.Error)
	}
	if st := statusOf(t, b.call(MethodStatus, nil)); st.Owner != OwnerNone {
		t.Fatalf("after device.clear: owner %s for the other user", st.Owner)
	}
	if resp := b.call(MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/mine/native"}); resp.Error != nil {
		t.Fatalf("device.set by the second user after release: %+v", resp.Error)
	}
	if st := statusOf(t, a.call(MethodStatus, nil)); st.Owner != OwnerOther {
		t.Fatalf("first user after the second took the computer: %s", st.Owner)
	}
	if strings.Contains(r.log.text(), "S-1-5-21") || strings.Contains(r.log.text(), "secret") {
		t.Errorf("the log has a SID or the feed url: %s", r.log.text())
	}
}

// leftoverRunner — туннель, у которого kill switch остался от прошлого запуска службы, а туннель не стартует: после
// Restore kill switch держит без туннеля (kill_switch: holding).
type leftoverRunner struct{ methodsRunner }

func (leftoverRunner) Leftover() (bool, error) { return true, nil }

// waitStatus — дождаться состояния автомата, для которого ok.
func waitStatus(t *testing.T, m *service.Machine, what string, ok func(service.Status) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok(m.Status()) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: status %+v", what, m.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestOtherUserDisconnectWhileHolding — решение владельца 01.11.2026: kill switch держит без туннеля (служба
// перезапустилась, подключиться заново не вышло) — второй пользователь Windows может «Отключить», и только это;
// отключение снимает kill switch и пишется в журнал с номером сессии без SID. Kill switch не держит — disconnect ему
// снова vpn_not_owner.
func TestOtherUserDisconnectWhileHolding(t *testing.T) {
	r := newOwnerRigRun(t, feedOnce{body: sampleFeed(t)}, leftoverRunner{})
	a, b := r.client(Caller{User: userOwner, Session: 1}), r.client(Caller{User: userOther, Session: 2})
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/secret/native"}); resp.Error != nil {
		t.Fatalf("device.set: %+v", resp.Error)
	}
	// До удержания: disconnect второму — отказ.
	if resp := b.call(MethodDisconnect, nil); resp.Error == nil || resp.Error.Code != CodeNotOwner {
		t.Fatalf("disconnect by the other user, kill switch off: %+v", resp.Error)
	}
	if err := r.store.Save(service.StoreIntent, []byte("connected")); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Restore(false); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, r.m, "holding after a failed reconnect", func(st service.Status) bool {
		return st.State == service.StateFailed && st.KillSwitch == service.KillSwitchHolding
	})
	if st := statusOf(t, b.call(MethodStatus, nil)); st.Owner != OwnerOther || st.KillSwitch != service.KillSwitchHolding {
		t.Fatalf("other user status: %+v", st)
	}
	// Остальное второму — по-прежнему vpn_not_owner.
	for _, m := range []string{MethodConnect, MethodDeviceClear, MethodFeedRefresh, MethodLogRead} {
		if resp := b.call(m, nil); resp.Error == nil || resp.Error.Code != CodeNotOwner {
			t.Errorf("%s by the other user while holding: %+v", m, resp.Error)
		}
	}
	if resp := b.call(MethodDisconnect, nil); resp.Error != nil {
		t.Fatalf("disconnect by the other user while holding: %+v", resp.Error)
	}
	waitStatus(t, r.m, "kill switch removed", func(st service.Status) bool {
		return st.State == service.StateDisconnected && st.KillSwitch == service.KillSwitchOff
	})
	text := r.log.text()
	if !strings.Contains(text, "ipc: disconnect by the user of session 2, not the device owner") {
		t.Errorf("the disconnect is not logged: %s", text)
	}
	if strings.Contains(text, "S-1-5-21") || strings.Contains(text, "secret") {
		t.Errorf("the log has a SID or the feed url: %s", text)
	}
	// Устройство и владелец остались: снято только удержание.
	if st := statusOf(t, a.call(MethodStatus, nil)); st.Owner != OwnerSelf || !st.FeedSource {
		t.Fatalf("owner after the other user's disconnect: %+v", st)
	}
	if resp := b.call(MethodDisconnect, nil); resp.Error == nil || resp.Error.Code != CodeNotOwner {
		t.Fatalf("disconnect by the other user after the kill switch is off: %+v", resp.Error)
	}
}

// TestOtherUserDisconnectRechecked — Owner.Allow видел удержание, а автомат к моменту отключения уже не держит (туннель
// поднялся): отключения нет, отказ vpn_not_owner со строкой журнала.
func TestOtherUserDisconnectRechecked(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	a, b := r.client(Caller{User: userOwner, Session: 1}), r.client(Caller{User: userOther, Session: 2})
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/secret/native"}); resp.Error != nil {
		t.Fatalf("device.set: %+v", resp.Error)
	}
	r.owner.WatchKillSwitch(func() string { return service.KillSwitchHolding })
	if resp := b.call(MethodDisconnect, nil); resp.Error == nil || resp.Error.Code != CodeNotOwner {
		t.Fatalf("disconnect after the hold ended: %+v", resp.Error)
	}
	if !strings.Contains(r.log.text(), "disconnect refused for the user of session 2: the kill switch no longer holds") {
		t.Errorf("log: %s", r.log.text())
	}
}

// TestDeviceSetInvalidKeepsNoOwner — неверный адрес ленты: ни адреса, ни владельца не остаётся.
func TestDeviceSetInvalidKeepsNoOwner(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	a := r.client(Caller{User: userOwner, Session: 1})
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: "http://panel.example/x"}); resp.Error == nil || resp.Error.Code != service.CodeFeedSourceInvalid {
		t.Fatalf("invalid url: %+v", resp.Error)
	}
	if _, err := r.store.Load(StoreOwner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner kept after an invalid device.set: %v", err)
	}
}

// TestEventsOwnerPerSubscriber — событие status у каждого подписчика со своим owner: владельцу — self, второму
// пользователю — other.
func TestEventsOwnerPerSubscriber(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	if _, err := r.s.access.(*Owner).Claim(Caller{User: userOwner, Session: 1}); err != nil {
		t.Fatal(err)
	}
	read := func(c net.Conn) Status {
		t.Helper()
		if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		f, err := ReadFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		var e Event
		var st Status
		if err := json.Unmarshal(f, &e); err != nil || json.Unmarshal(e.Data, &st) != nil {
			t.Fatalf("event %s", f)
		}
		return st
	}
	subscribe := func(c Caller) net.Conn {
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		go r.s.ServeEvents(context.Background(), a, acceptAs(c)) // итог соединения (закрытие в конце теста) тесту не нужен
		cl := &client{t: t, c: b}
		cl.hello()
		return b
	}
	mine, theirs := subscribe(Caller{User: userOwner, Session: 1}), subscribe(Caller{User: userOther, Session: 2})
	if read(mine).Owner != OwnerSelf || read(theirs).Owner != OwnerOther {
		t.Fatal("first events: wrong owner")
	}
	if err := r.s.PublishStatus(r.m.Status()); err != nil {
		t.Fatal(err)
	}
	if read(mine).Owner != OwnerSelf || read(theirs).Owner != OwnerOther {
		t.Fatal("published events: wrong owner")
	}
}

// TestDeviceID — идентификатор создаётся один раз и не меняется; испорченный — новый со строкой журнала; хранилище
// отказало — device_id_unavailable; модель неизвестна — DefaultModel со строкой журнала.
func TestDeviceID(t *testing.T) {
	l := &memLog{}
	store := &service.MemStore{}
	ids := NewDeviceIDs(store, l, func() (string, error) { return "", errors.New("no bios key") })
	a, err := ids.Get()
	if err != nil || !deviceIDRe.MatchString(a.DeviceID) || a.Model != DefaultModel {
		t.Fatalf("first: %+v, %v", a, err)
	}
	b, err := NewDeviceIDs(store, l, func() (string, error) { return "Dell Inc. XPS 13", nil }).Get()
	if err != nil || b.DeviceID != a.DeviceID || b.Model != "Dell Inc. XPS 13" {
		t.Fatalf("second: %+v, %v", b, err)
	}
	if !strings.Contains(l.text(), "computer model is unknown (no bios key)") {
		t.Errorf("default model is not logged: %s", l.text())
	}
	if err := store.Save(StoreDeviceID, []byte("garbage")); err != nil {
		t.Fatal(err)
	}
	c, err := ids.Get()
	if err != nil || c.DeviceID == a.DeviceID || !deviceIDRe.MatchString(c.DeviceID) || !strings.Contains(l.text(), "device id record is damaged") {
		t.Fatalf("damaged: %+v, %v", c, err)
	}
	_, err = NewDeviceIDs(&failStore{}, l, func() (string, error) { return "", nil }).Get()
	if service.Code(err) != CodeDeviceIDUnavailable {
		t.Fatalf("broken store: %v", err)
	}
}

// TestModelName — строки BIOS: заглушки производителей плат не в счёт, производитель не повторяется.
func TestModelName(t *testing.T) {
	for _, c := range []struct{ man, prod, want string }{
		{"LENOVO", "20XW0055US", "Lenovo 20XW0055US"},
		{"Dell Inc.", "XPS 13 9310", "Dell XPS 13 9310"},
		{"System manufacturer", "System Product Name", ""},
		{"To be filled by O.E.M.", "To be filled by O.E.M.", ""},
		{"ASUS", "ASUS  TUF Gaming", "ASUS TUF Gaming"},
		{"ASUSTeK COMPUTER INC.", "ROG STRIX B550-F GAMING", "ASUS ROG STRIX B550-F GAMING"},
		{"", "Surface Laptop 5", "Surface Laptop 5"},
		{"Micro-Star International Co., Ltd.", "Default string", "MSI"},
		{"Gigabyte Technology Co., Ltd.", "B550 AORUS PRO V2", "Gigabyte B550 AORUS PRO V2"},
		{"Framework Computer Inc.", "Laptop 13", "Framework Laptop 13"},
		{"Ltd.", "Box", "Ltd. Box"},
	} {
		if got := modelName(c.man, c.prod); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.man, c.prod, got, c.want)
		}
	}
}
