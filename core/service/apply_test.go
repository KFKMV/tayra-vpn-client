package service

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// editFeed — копия ленты с правкой f по разобранному JSON.
func editFeed(t *testing.T, body []byte, f func(root map[string]any)) []byte {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	f(root)
	out, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func flipLAN(root map[string]any) {
	s := root["settings"].(map[string]any)
	s["lan_bypass"] = !s["lan_bypass"].(bool)
}

// connectedHarness — VPN подключён через de-1/vless-reality.
func connectedHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	h.run.answers["de-1/vless-xhttp"] = true
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateConnected)
	return h
}

// waitApply — итог применения настроек result за 5 с.
func (h *harness) waitApply(t *testing.T, result string) Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := h.m.Status(); s.SettingsApply != nil && s.SettingsApply.Result == result && s.State != StateReconnecting && s.State != StateProbing {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("settings apply %s not reached: %+v; calls %v; log %v", result, h.m.Status(), h.run.got(), h.log.lines)
	return Status{}
}

// TestApplyFeedSettingsWhileConnected — настройки устройства сменились при подключённом VPN (полевой журнал 0.9.3:
// «Доступ к локальной сети» применялся только после переподключения): туннель заново на новой ленте с тем же вариантом,
// без «Отключить» (stop без hold не вызывается), время подключения то же, итог — applied.
func TestApplyFeedSettingsWhileConnected(t *testing.T) {
	h := connectedHarness(t)
	before := h.m.Status()
	h.feeds.body = editFeed(t, h.feeds.body, flipLAN)
	if _, err := h.m.RefreshFeed(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := h.waitApply(t, ApplyApplied)
	if s.State != StateConnected || s.Current != "de-1/vless-reality" || s.KillSwitch != KillSwitchOn ||
		s.ConnectedSinceMillis != before.ConnectedSinceMillis {
		t.Fatalf("after the apply %+v (before %+v)", s, before)
	}
	want := []string{"start de-1/vless-reality", "probe de-1/vless-reality", "start de-1/vless-reality", "probe de-1/vless-reality"}
	if got := h.run.got(); !slices.Equal(got, want) {
		t.Fatalf("calls %v, want %v", got, want)
	}
	if !h.log.has("new feed with other connections: starting the tunnel on it with de-1/vless-reality") ||
		!h.log.has("device settings applied") {
		t.Fatalf("log %v", h.log.lines)
	}
	if string(h.m.feed) != string(h.feeds.body) {
		t.Fatal("the machine does not run on the new feed")
	}
}

// TestApplyFeedSameConnections — новая лента с теми же подключениями (только порядок мест): туннель остаётся, итога
// применения нет (настройки те же).
func TestApplyFeedSameConnections(t *testing.T) {
	h := connectedHarness(t)
	h.feeds.body = editFeed(t, h.feeds.body, func(root map[string]any) {
		root["place_order"] = map[string]any{"rule": "manual"}
	})
	if _, err := h.m.RefreshFeed(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !h.log.has("new feed with the same connections: the connection stays") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !h.log.has("new feed with the same connections") || len(h.run.got()) != 2 || h.m.Status().SettingsApply != nil {
		t.Fatalf("calls %v, status %+v, log %v", h.run.got(), h.m.Status(), h.log.lines)
	}
}

// TestApplyFeedChoiceChanged — те же подключения, другой выбор протокола: подбор под новый выбор без перезапуска туннеля.
func TestApplyFeedChoiceChanged(t *testing.T) {
	h := connectedHarness(t)
	h.feeds.body = editFeed(t, h.feeds.body, func(root map[string]any) {
		for _, n := range root["nodes"].([]any) {
			for _, e := range n.(map[string]any)["endpoints"].([]any) {
				ep := e.(map[string]any)
				ep["choice_protocol"] = ep["endpoint"].(map[string]any)["id"] == "vless-xhttp"
			}
		}
	})
	if _, err := h.m.RefreshFeed(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.m.Status().Current != "de-1/vless-xhttp" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s := h.wait(t, StateConnected)
	want := []string{"start de-1/vless-reality", "probe de-1/vless-reality", "select de-1/vless-xhttp", "probe de-1/vless-xhttp"}
	if s.Current != "de-1/vless-xhttp" || !slices.Equal(h.run.got(), want) {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
}

// TestApplyFeedFails — туннель на новой ленте не поднялся: отказ с кодом, kill switch держит (VPN не отключали), итог —
// failed с тем же кодом.
func TestApplyFeedFails(t *testing.T) {
	h := connectedHarness(t)
	h.run.mu.Lock()
	h.run.startErr["de-1/vless-reality"] = coreerr.New(coreerr.EngineStartFailed, "boom")
	h.run.mu.Unlock()
	h.feeds.body = editFeed(t, h.feeds.body, flipLAN)
	if _, err := h.m.RefreshFeed(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := h.waitApply(t, ApplyFailed)
	if s.State != StateFailed || s.ErrorCode != coreerr.EngineStartFailed || s.KillSwitch != KillSwitchHolding ||
		s.KillSwitchReason != HoldConnectionLost || s.SettingsApply.Code != coreerr.EngineStartFailed {
		t.Fatalf("status %+v / %+v", s, s.SettingsApply)
	}
	if got := h.run.got(); got[len(got)-1] != "stop hold" {
		t.Fatalf("calls %v", got)
	}
}

// TestApplyFeedPendingWhileProbing — лента с другими настройками пришла во время замера: интерфейсу сразу pending,
// после «подключено» — туннель заново на ней и applied.
func TestApplyFeedPendingWhileProbing(t *testing.T) {
	h := newHarness(t, true)
	h.run.answers["de-1/vless-reality"] = true
	gate := make(chan struct{})
	h.run.mu.Lock()
	h.run.probeGate = gate
	h.run.mu.Unlock()
	if err := h.m.Connect(); err != nil {
		t.Fatal(err)
	}
	h.wait(t, StateProbing)
	h.feeds.body = editFeed(t, h.feeds.body, flipLAN)
	if _, err := h.m.RefreshFeed(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := h.m.Status(); s.SettingsApply == nil || s.SettingsApply.Result != ApplyPending {
		t.Fatalf("no pending while probing: %+v", s.SettingsApply)
	}
	pendingAt := h.m.Status().SettingsApply.AtMillis
	h.run.mu.Lock()
	h.run.probeGate = nil
	h.run.mu.Unlock()
	close(gate)
	s := h.waitApply(t, ApplyApplied)
	if s.State != StateConnected || s.SettingsApply.AtMillis <= pendingAt {
		t.Fatalf("status %+v / %+v", s, s.SettingsApply)
	}
	want := []string{"start de-1/vless-reality", "probe de-1/vless-reality", "start de-1/vless-reality", "probe de-1/vless-reality"}
	if got := h.run.got(); !slices.Equal(got, want) {
		t.Fatalf("calls %v", got)
	}
}

// TestApplyFeedDisconnected — VPN отключён: лента только в состоянии для экранов, туннеля и итога применения нет.
func TestApplyFeedDisconnected(t *testing.T) {
	h := newHarness(t, true)
	h.feeds.body = editFeed(t, h.feeds.body, flipLAN)
	if _, err := h.m.RefreshFeed(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if s := h.m.Status(); s.SettingsApply != nil || len(h.run.got()) != 0 || len(s.Variants) == 0 {
		t.Fatalf("status %+v, calls %v", s, h.run.got())
	}
}
