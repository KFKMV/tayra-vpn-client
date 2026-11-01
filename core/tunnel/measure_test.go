package tunnel

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// slowFirst — первый запрос (подготовка: подъём устройства, рукопожатие) медленный, следующие — быстрые.
type slowFirst struct {
	calls int
	first time.Duration
}

func (s *slowFirst) RoundTrip(r *http.Request) (*http.Response, error) {
	s.calls++
	if s.calls == 1 {
		time.Sleep(s.first)
	}
	return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// TestMeasureWarmupIsNotTheProbeTime — время подготовки (подъём AmneziaWG, соединение с нодой) не входит в замер, а
// видно отдельно.
func TestMeasureWarmupIsNotTheProbeTime(t *testing.T) {
	rt := &slowFirst{first: 300 * time.Millisecond}
	r, err := measure(context.Background(), rt, "n/awg", "http://probe.test/generate_204", true)
	if err != nil {
		t.Fatal(err)
	}
	if rt.calls != 2 {
		t.Fatalf("calls = %d, want 2 (warm-up and probe)", rt.calls)
	}
	if r.WarmupMillis < 300 || r.Millis >= 300 {
		t.Fatalf("warmup=%d millis=%d: the warm-up must not be the probe time", r.WarmupMillis, r.Millis)
	}
}

// TestMeasureSameForEveryEndpoint — честный замер: у «холодного» входа (соединение с нодой ещё не поднято) и у
// «тёплого» (текущий, через него уже идёт трафик — у XHTTP готов xmux) замеряется одно и то же — второй запрос
// после подготовки. Без подготовки холодный проигрывал бы только из-за подъёма соединения.
func TestMeasureSameForEveryEndpoint(t *testing.T) {
	cold := &slowFirst{first: 200 * time.Millisecond}
	warm := &slowFirst{first: 0}
	c, err := measure(context.Background(), cold, "n/reality", "http://probe.test/generate_204", true)
	if err != nil {
		t.Fatal(err)
	}
	w, err := measure(context.Background(), warm, "n/xhttp", "http://probe.test/generate_204", true)
	if err != nil {
		t.Fatal(err)
	}
	if cold.calls != 2 || warm.calls != 2 {
		t.Fatalf("calls cold=%d warm=%d, want 2 each", cold.calls, warm.calls)
	}
	if c.Millis >= 100 || w.Millis >= 100 {
		t.Fatalf("cold=%d ms warm=%d ms: the measured request must not include the warm-up", c.Millis, w.Millis)
	}
}
