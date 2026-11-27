package singbox

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
)

// TestDestinationFamily — строка sing-box об отказе набора: адрес вычищен, семейство — видно (полевой журнал 0.9.3+25:
// по «[ip]» нельзя было понять, что отказывал IPv6 мимо VPN).
func TestDestinationFamily(t *testing.T) {
	var l lines
	w := logWriter{l: &l, level: log.LevelDebug}
	w.WriteMessage(log.LevelError, "[123 1ms] connection: open connection to [2001:db8::1]:443 using outbound/direct[direct]: "+
		"dial tcp [2001:db8::1]:443: connectex: A socket operation was attempted to an unreachable network.")
	w.WriteMessage(log.LevelError, "[124 5s] connection: open connection to 192.0.2.1:443 using outbound/direct[direct]: i/o timeout")
	w.WriteMessage(log.LevelError, "[125 5s] connection: open connection to example.com:443 using outbound/vpn[ep-0]: i/o timeout")
	want := []string{"(destination ipv6)", "(destination ipv4)", ""}
	for i, line := range l {
		if strings.Contains(line, "2001:db8") || strings.Contains(line, "192.0.2.1") {
			t.Errorf("address in the journal: %s", line)
		}
		if want[i] == "" && strings.Contains(line, "(destination") || want[i] != "" && !strings.HasSuffix(line, want[i]) {
			t.Errorf("line %d: %s, want %q", i, line, want[i])
		}
	}
}
