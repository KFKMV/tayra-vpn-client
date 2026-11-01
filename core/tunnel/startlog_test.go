package tunnel

import (
	"fmt"
	"strings"
	"testing"
)

type logLines []string

func (l *logLines) Log(level, m string) { *l = append(*l, level+" "+m) }

// Строки сборки входов: тип у нескольких входов — одна сводная строка (подробности — debug), у одного — как есть,
// после flush — без изменений.
func TestStartLogSummary(t *testing.T) {
	var out logLines
	sl := newStartLog(&out)
	for i := range 12 {
		key := fmt.Sprintf("node-%d/trojan-ws", i)
		sl.at(key)
		sl.Log("info", "tunnel endpoint "+key+" profile=trojan engine=xray runs on the sing-box adapter: first write")
		sl.Log("warn", "xray: core: Xray 26.3.27 started")
	}
	sl.at("node-x/awg")
	sl.Log("warn", "tunnel endpoint node-x/awg: resolve failed")
	sl.flush()
	sl.Log("info", "after start")

	var debug, other []string
	for _, l := range out {
		if strings.HasPrefix(l, "debug ") {
			debug = append(debug, l)
		} else {
			other = append(other, l)
		}
	}
	if len(debug) != 24 {
		t.Errorf("debug lines: %d, want 24 (every original line)", len(debug))
	}
	want := []string{
		"info tunnel start: tunnel endpoint <endpoint> profile=trojan engine=xray runs on the sing-box adapter: first write " +
			"[×12, endpoints 12: node-0/trojan-ws, node-1/trojan-ws, node-2/trojan-ws, node-3/trojan-ws, node-4/trojan-ws, " +
			"node-5/trojan-ws, node-6/trojan-ws, node-7/trojan-ws, node-8/trojan-ws, node-9/trojan-ws +2 more (debug level)]",
		"warn tunnel start: xray: core: Xray 26.3.27 started [×12, endpoints 12: node-0/trojan-ws, node-1/trojan-ws, " +
			"node-2/trojan-ws, node-3/trojan-ws, node-4/trojan-ws, node-5/trojan-ws, node-6/trojan-ws, node-7/trojan-ws, " +
			"node-8/trojan-ws, node-9/trojan-ws +2 more (debug level)]",
		"warn tunnel endpoint node-x/awg: resolve failed",
		"info after start",
	}
	if strings.Join(other, "\n") != strings.Join(want, "\n") {
		t.Errorf("lines:\n%s\nwant:\n%s", strings.Join(other, "\n"), strings.Join(want, "\n"))
	}
}
