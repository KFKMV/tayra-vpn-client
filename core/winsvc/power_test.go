package winsvc

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/service"
)

type fakeResumer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeResumer) Resumed(why string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, why)
	return f.err
}

type lines struct {
	mu sync.Mutex
	l  []string
}

func (l *lines) Log(level, msg string) {
	l.mu.Lock()
	l.l = append(l.l, level+" "+msg)
	l.mu.Unlock()
}

// TestPowerEvents — события питания SCM (поддельные): пробуждение после сна и гибернации (быстрый запуск Windows) —
// один вызов автомата на пробуждение (PBT_APMRESUMEAUTOMATIC), остальные события — только строка журнала; отказ
// автомата — строка error.
func TestPowerEvents(t *testing.T) {
	f, log := &fakeResumer{}, &lines{}
	for _, e := range []uint32{pbtAPMSUSPEND, pbtAPMRESUMEAUTOMATIC, pbtAPMRESUMESUSPEND, pbtAPMPOWERSTATUSCHANGE, pbtPOWERSETTINGCHANGE, 0x99} {
		onPowerEvent(f, log, e)
	}
	if !slices.Equal(f.calls, []string{ResumeWhy}) {
		t.Fatalf("resumed %v", f.calls)
	}
	for _, want := range []string{"power event: suspend", "power event: resume (automatic)", "power event: resume (user)",
		"power event: event 0x99"} {
		if !slices.ContainsFunc(log.l, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("no %q in %v", want, log.l)
		}
	}
	f.err = errors.New("vpn machine queue is full")
	onPowerEvent(f, log, pbtAPMRESUMEAUTOMATIC)
	if !slices.Contains(log.l, "error resume is not handled: vpn machine queue is full") {
		t.Fatalf("log %v", log.l)
	}
}

// TestPowerEventMachine — поддельное пробуждение до автомата службы: VPN не был подключён — остаётся отключённым, со
// строкой журнала «restoring disconnected» (быстрый запуск после «Отключить» при включённом «Подключать VPN при
// включении компьютера» — явное «Отключить» важнее).
func TestPowerEventMachine(t *testing.T) {
	log := &lines{}
	m := service.New(service.Defaults(), log, &service.MemStore{}, service.Fetcher{}, methodsRunner{}, nil)
	go m.Run()
	t.Cleanup(m.Close)
	onPowerEvent(m, log, pbtAPMRESUMEAUTOMATIC)
	want := ResumeWhy + ": restoring disconnected (vpn disconnected, kill switch off, saved intent none): the vpn stays disconnected"
	deadline := time.Now().Add(5 * time.Second)
	for {
		log.mu.Lock()
		ok := slices.Contains(log.l, "info "+want)
		log.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q in %v", want, log.l)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := m.Status(); st.State != service.StateDisconnected || st.KillSwitch != service.KillSwitchOff {
		t.Fatalf("status %+v", st)
	}
}
