package service

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// saveFeed — сохранённая лента у службы (как после прошлого подключения).
func (h *harness) saveFeed(t *testing.T) {
	t.Helper()
	b, err := json.Marshal(savedFeed{Body: h.feeds.body, ETag: "e", FetchedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.Save(StoreFeed, b); err != nil {
		t.Fatal(err)
	}
}

// TestConnectAtBoot — «Подключать VPN при включении компьютера» (vpn_connect_on_boot, решение 02.11.2026): первый
// запуск службы после включения Windows с включённой настройкой подключает VPN по сохранённой ленте, как «Подключить».
func TestConnectAtBoot(t *testing.T) {
	h := newHarness(t, true)
	h.saveFeed(t)
	h.run.answers["de-1/vless-reality"] = true
	if err := h.m.Restore(true); err != nil {
		t.Fatal(err)
	}
	if s := h.wait(t, StateConnected); s.KillSwitch != KillSwitchOn || s.Current != "de-1/vless-reality" || s.KillSwitchReason != "" {
		t.Fatalf("status %+v", s)
	}
	// Решение 03.11.2026: сначала интернет закрыт (kill switch «держать»), затем подключение.
	if got := h.run.got(); !slices.Equal(got, []string{"hold", "start de-1/vless-reality", "probe de-1/vless-reality"}) {
		t.Fatalf("calls %v", got)
	}
	if _, err := h.store.Load(StoreIntent); err != nil {
		t.Fatal("intent is not saved after connecting at windows start")
	}
	if !h.log.has("connect at windows start (vpn_connect_on_boot): connecting") {
		t.Fatalf("log %v", h.log.lines)
	}
}

// TestConnectAtBootOff — настройка выключена (или это не первый запуск службы): VPN сам не подключается, намерение
// прошлой загрузки сбрасывается, как до W3.
func TestConnectAtBootOff(t *testing.T) {
	h := newHarness(t, true)
	h.saveFeed(t)
	if err := h.store.Save(StoreIntent, []byte("connected")); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Restore(false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !h.log.has("not connecting by itself") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s := h.m.Status(); s.State != StateDisconnected || len(h.run.got()) != 0 {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
	if _, err := h.store.Load(StoreIntent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("intent is kept: %v", err)
	}
}

// TestConnectAtBootRefusals — подключать нечего (не выполнен вход, нет ленты): интернет не закрывается, отказ — строкой
// журнала с кодом; подключить не вышло — kill switch держит (решение 03.11.2026, правило первой попытки здесь не
// действует).
func TestConnectAtBootRefusals(t *testing.T) {
	t.Run("signed out", func(t *testing.T) {
		h := newHarness(t, false)
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for !h.log.has("connect at windows start: not connecting (feed_source_missing)") && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if s := h.m.Status(); s.State != StateDisconnected || len(h.run.got()) != 0 || !h.log.has("not connecting (feed_source_missing)") ||
			!h.log.has("the internet is not closed") {
			t.Fatalf("status %+v, calls %v, log %v", s, h.run.got(), h.log.lines)
		}
	})
	t.Run("no saved feed", func(t *testing.T) {
		h := newHarness(t, true)
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		if s := h.wait(t, StateFailed); s.ErrorCode != CodeFeedMissing || s.KillSwitch != KillSwitchOff {
			t.Fatalf("status %+v", s)
		}
		if h.feeds.n != 0 || slices.Contains(h.run.got(), "start de-1/vless-reality") || slices.Contains(h.run.got(), "hold") {
			t.Fatalf("feed requests %d, calls %v", h.feeds.n, h.run.got())
		}
	})
	t.Run("no network", func(t *testing.T) {
		h := newHarness(t, true)
		h.saveFeed(t)
		h.run.network = false
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		if s := h.wait(t, StateConnecting); s.Step != StepFeed || s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldBootConnect {
			t.Fatalf("waiting for the network: %+v", s)
		}
		if s := h.wait(t, StateFailed); s.ErrorCode != CodeNetworkUnavailable || s.KillSwitch != KillSwitchHolding ||
			s.KillSwitchReason != HoldBootConnect {
			t.Fatalf("status %+v", s)
		}
		h.waitLog(t, "attempt 1 failed, the internet stays closed")
		// Повтор без сети — без попытки подключения, следующая пауза.
		h.waitLog(t, "no network outside the tunnel yet")
		if slices.ContainsFunc(h.run.got(), func(c string) bool { return strings.HasPrefix(c, "start") }) {
			t.Fatalf("started without a network: %v", h.run.got())
		}
	})
	t.Run("network comes later", func(t *testing.T) {
		h := newHarness(t, true)
		h.saveFeed(t)
		h.run.answers["de-1/vless-reality"] = true
		h.run.network = false
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		h.wait(t, StateConnecting)
		h.run.mu.Lock()
		h.run.network = true
		h.run.mu.Unlock()
		if s := h.wait(t, StateConnected); s.KillSwitch != KillSwitchOn {
			t.Fatalf("status %+v", s)
		}
	})
	t.Run("no variant answers", func(t *testing.T) {
		h := newHarness(t, true)
		h.saveFeed(t)
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		s := h.wait(t, StateFailed)
		if s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldBootConnect || slices.Contains(h.run.got(), "stop") ||
			!slices.Contains(h.run.got(), "stop hold") {
			t.Fatalf("status %+v, calls %v", s, h.run.got())
		}
		if _, err := h.store.Load(StoreIntent); err != nil {
			t.Fatalf("intent is not kept while the internet is closed at windows start: %v", err)
		}
	})
	t.Run("kill switch is not applied", func(t *testing.T) {
		h := newHarness(t, true)
		h.saveFeed(t)
		h.run.holdErr = codeErr(CodeKillSwitchFailed, "wfp: access denied")
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		if s := h.wait(t, StateFailed); s.ErrorCode != CodeKillSwitchFailed || s.KillSwitch != KillSwitchOff {
			t.Fatalf("status %+v", s)
		}
		if slices.ContainsFunc(h.run.got(), func(c string) bool { return strings.HasPrefix(c, "start") }) ||
			!h.log.has("the internet is not closed, the kill switch is not applied") {
			t.Fatalf("calls %v, log %v", h.run.got(), h.log.lines)
		}
	})
	t.Run("kill switch of a crash wins", func(t *testing.T) {
		// Фильтры от прошлого запуска стоят — Windows не перезагружалась: сверка kill switch, как раньше (подключение
		// с удержанием), а не подключение при включении компьютера.
		h := newHarness(t, true)
		h.saveFeed(t)
		h.run.leftover = true
		if err := h.store.Save(StoreIntent, []byte("connected")); err != nil {
			t.Fatal(err)
		}
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		if s := h.wait(t, StateFailed); s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldServiceRestarted {
			t.Fatalf("status %+v", s)
		}
	})
}

// waitLog — строка журнала с s за 5 с.
func (h *harness) waitLog(t *testing.T, s string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !h.log.has(s) {
		if time.Now().After(deadline) {
			t.Fatalf("no log line %q: %v", s, h.log.lines)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// sawHolding — среди событий status было «отказ, kill switch держит (boot_connect)»: его видит интерфейс (уведомление,
// строка главного экрана, значок трея).
func (h *harness) sawHolding() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.ContainsFunc(h.seen, func(s Status) bool {
		return s.State == StateFailed && s.KillSwitch == KillSwitchHolding && s.KillSwitchReason == HoldBootConnect
	})
}

// TestHoldAtBoot — решение владельца 03.11.2026: при подключении после включения компьютера интернет закрыт с первого
// действия службы (HoldAtBoot — до подключения, до канала и монитора сети), намерение сохранено; подключение — kill
// switch «работает», а не снят.
func TestHoldAtBoot(t *testing.T) {
	h := newHarness(t, true)
	h.saveFeed(t)
	h.run.answers["de-1/vless-reality"] = true
	if err := h.m.HoldAtBoot(); err != nil {
		t.Fatal(err)
	}
	s := h.m.Status()
	if got := h.run.got(); !slices.Equal(got, []string{"hold"}) || s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldBootConnect ||
		s.State != StateConnecting {
		t.Fatalf("calls %v, status %+v", got, s)
	}
	if _, err := h.store.Load(StoreIntent); err != nil {
		t.Fatal("intent is not saved with the hold at windows start")
	}
	// Фильтры HoldAtBoot — не «kill switch прошлого запуска»: Restore подключает, а не сверяет.
	h.run.leftover = true
	if err := h.m.Restore(true); err != nil {
		t.Fatal(err)
	}
	if s := h.wait(t, StateConnected); s.KillSwitch != KillSwitchOn || s.KillSwitchReason != "" {
		t.Fatalf("status %+v", s)
	}
	if got := h.run.got(); !slices.Equal(got, []string{"hold", "start de-1/vless-reality", "probe de-1/vless-reality"}) {
		t.Fatalf("calls %v", got)
	}
	if h.log.has("previous service run") {
		t.Fatalf("the hold at windows start was taken for a leftover: %v", h.log.lines)
	}
}

// TestHoldAtBootNothingToConnect — без входа и без сохранённой ленты интернет не закрывается: подключать нечем.
func TestHoldAtBootNothingToConnect(t *testing.T) {
	for name, h := range map[string]*harness{"signed out": newHarness(t, false), "no saved feed": newHarness(t, true)} {
		if err := h.m.HoldAtBoot(); err != nil {
			t.Fatal(name, err)
		}
		if s := h.m.Status(); len(h.run.got()) != 0 || s.KillSwitch != KillSwitchOff {
			t.Fatalf("%s: calls %v, status %+v", name, h.run.got(), s)
		}
	}
}

// TestConnectAtBootRetries — отказ при включении компьютера: kill switch держит, событие status с удержанием, повторы с
// растущей паузой; ответила нода — подключено, kill switch «работает», повторов больше нет.
func TestConnectAtBootRetries(t *testing.T) {
	h := newHarness(t, true)
	h.saveFeed(t)
	if err := h.m.HoldAtBoot(); err != nil {
		t.Fatal(err)
	}
	if err := h.m.Restore(true); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateFailed)
	if !h.sawHolding() {
		t.Fatalf("no status event with the hold: %+v", h.m.Status())
	}
	h.waitLog(t, "attempt 1 failed, the internet stays closed; retrying in 40ms")
	h.waitLog(t, "connect at windows start: retry 1 while the internet is closed: connecting")
	h.waitLog(t, "attempt 2 failed, the internet stays closed; retrying in 80ms")
	h.waitLog(t, "attempt 3 failed, the internet stays closed; retrying in 100ms")
	if s := h.m.Status(); s.KillSwitch != KillSwitchHolding || s.KillSwitchReason != HoldBootConnect || slices.Contains(h.run.got(), "stop") {
		t.Fatalf("the hold is removed while retrying: %+v, calls %v", s, h.run.got())
	}
	h.run.mu.Lock()
	h.run.answers["de-1/vless-reality"] = true
	h.run.mu.Unlock()
	if s := h.wait(t, StateConnected); s.KillSwitch != KillSwitchOn || s.KillSwitchReason != "" {
		t.Fatalf("status %+v", s)
	}
	n := len(h.run.got())
	time.Sleep(300 * time.Millisecond)
	if got := h.run.got(); len(got) != n || h.m.Status().State != StateConnected {
		t.Fatalf("retries after connecting: %v", got[n:])
	}
}

// TestConnectAtBootDisconnect — «Отключить», пока интернет закрыт после отказа при включении компьютера: kill switch
// снят, намерение сброшено, повторов больше нет; так же — «Отключить» второго пользователя Windows (решение 01.11.2026).
func TestConnectAtBootDisconnect(t *testing.T) {
	for _, other := range []bool{false, true} {
		h := newHarness(t, true)
		h.saveFeed(t)
		if err := h.m.HoldAtBoot(); err != nil {
			t.Fatal(err)
		}
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		h.wait(t, StateFailed)
		if other {
			if ok, err := h.m.DisconnectWhileHolding(); !ok || err != nil {
				t.Fatalf("disconnect while holding: %t %v", ok, err)
			}
		} else if err := h.m.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if s := h.wait(t, StateDisconnected); s.KillSwitch != KillSwitchOff || s.KillSwitchReason != "" {
			t.Fatalf("status %+v", s)
		}
		if got := h.run.got(); got[len(got)-1] != "stop" {
			t.Fatalf("calls %v", got)
		}
		if _, err := h.store.Load(StoreIntent); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("intent is kept after «Disconnect»: %v", err)
		}
		n := len(h.run.got())
		time.Sleep(300 * time.Millisecond)
		if got := h.run.got(); len(got) != n || h.m.Status().State != StateDisconnected {
			t.Fatalf("retries after «Disconnect»: %v", got[n:])
		}
	}
}

// TestConnectAtBootNetworkChange — сеть появилась, пока интернет закрыт после отказа: попытка сразу.
func TestConnectAtBootNetworkChange(t *testing.T) {
	h := newHarness(t, true)
	h.saveFeed(t)
	// Пауза повтора — час: подключиться может только попытка от смены сети. Запись — до Restore (очередь автомата).
	h.m.cfg.BootRetryFirst, h.m.cfg.BootRetryMax = time.Hour, time.Hour
	if err := h.m.Restore(true); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateFailed)
	h.waitLog(t, "retrying in 1h0m0s")
	h.run.mu.Lock()
	h.run.answers["de-1/vless-reality"] = true
	h.run.mu.Unlock()
	if err := h.m.NetworkChanged("network changed"); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateConnected)
	if !h.log.has("connect at windows start: network changed while the internet is closed: connecting") {
		t.Fatalf("log %v", h.log.lines)
	}
}

// TestResumed — пробуждение после сна или гибернации (быстрый запуск Windows, решение 03.11.2026): VPN возвращается в
// то состояние, которое было; строка журнала «restoring <состояние>».
func TestResumed(t *testing.T) {
	const why = "resume after sleep or hibernation"
	t.Run("connected", func(t *testing.T) {
		h := newHarness(t, true)
		h.run.answers["de-1/vless-reality"] = true
		if err := h.m.Connect(); err != nil {
			t.Fatal(err)
		}
		h.wait(t, StateConnected)
		if err := h.m.Resumed(why); err != nil {
			t.Fatal(err)
		}
		h.waitLog(t, why+": restoring connected (vpn connected, kill switch on, saved intent connected)")
		h.waitLog(t, why+": reconnected through de-1/vless-reality")
		if s := h.m.Status(); s.State != StateConnected || s.KillSwitch != KillSwitchOn {
			t.Fatalf("status %+v", s)
		}
	})
	t.Run("disconnected by the user with connect at windows start on", func(t *testing.T) {
		// Пользователь нажал «Отключить» перед «Завершением работы» с быстрым запуском: VPN остаётся отключённым.
		h := newHarness(t, true)
		h.saveFeed(t)
		if err := h.m.Resumed(why); err != nil {
			t.Fatal(err)
		}
		h.waitLog(t, why+": restoring disconnected (vpn disconnected, kill switch off, saved intent none): the vpn stays disconnected")
		if s := h.m.Status(); s.State != StateDisconnected || len(h.run.got()) != 0 {
			t.Fatalf("status %+v, calls %v", s, h.run.got())
		}
	})
	t.Run("stale intent", func(t *testing.T) {
		h := newHarness(t, true)
		if err := h.store.Save(StoreIntent, []byte("connected")); err != nil {
			t.Fatal(err)
		}
		if err := h.m.Resumed(why); err != nil {
			t.Fatal(err)
		}
		h.waitLog(t, "clearing the intent")
		if _, err := h.store.Load(StoreIntent); !errors.Is(err, os.ErrNotExist) || len(h.run.got()) != 0 {
			t.Fatalf("intent %v, calls %v", err, h.run.got())
		}
	})
	t.Run("holding after a failure", func(t *testing.T) {
		h := newHarness(t, true)
		h.saveFeed(t)
		if err := h.m.Restore(true); err != nil {
			t.Fatal(err)
		}
		h.wait(t, StateFailed)
		h.run.mu.Lock()
		h.run.answers["de-1/vless-reality"] = true
		h.run.mu.Unlock()
		if err := h.m.Resumed(why); err != nil {
			t.Fatal(err)
		}
		if s := h.wait(t, StateConnected); s.KillSwitch != KillSwitchOn {
			t.Fatalf("status %+v", s)
		}
		h.waitLog(t, why+": restoring connected")
	})
}
