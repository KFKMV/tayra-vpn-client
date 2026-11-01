package tunnel

import (
	"fmt"
	"strings"
	"sync"

	"github.com/kfkmv/android-vpn-client/core/engine"
)

// startLogShownKeys — сколько входов перечисляется в сводной строке; остальные — числом (полный список — в строках
// уровня debug перед сводкой).
const startLogShownKeys = 10

// startLog — сводка журнала запуска туннеля по входам (docs/07-configuration.md, «Журнал»). Сборка входов пишет
// строки на каждый вход (замена движка, udp_over_tcp, «Xray started», отказ входа): у ленты из 31 входа — больше сотни
// почти одинаковых строк. Пока идёт сборка, строки собираются по типу сообщения — тексту, в котором ключ текущего входа
// заменён на «<endpoint>», и уровню; [startLog.flush] пишет на каждый тип одну строку со списком входов (или их
// числом). Тип, встретившийся у одного входа, пишется как есть. Каждая исходная строка сводного типа уходит в журнал
// на уровне debug (в logcat, не в файл службы) — подробности не теряются.
//
// После flush строки идут в журнал платформы без изменений: Xray и AmneziaWG держат этот журнал и после запуска.
type startLog struct {
	out engine.Logger

	mu     sync.Mutex
	key    string
	done   bool
	groups []*startGroup
	index  map[string]*startGroup
}

type startGroup struct {
	level, text string
	keys        []string
	lines       []string
}

func newStartLog(out engine.Logger) *startLog {
	return &startLog{out: out, index: map[string]*startGroup{}}
}

// at — строки дальше относятся ко входу key (до следующего at).
func (s *startLog) at(key string) {
	s.mu.Lock()
	s.key = key
	s.mu.Unlock()
}

// Log — engine.Logger.
func (s *startLog) Log(level, message string) {
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		s.out.Log(level, message)
		return
	}
	defer s.mu.Unlock()
	text := message
	if s.key != "" {
		text = strings.ReplaceAll(message, s.key, "<endpoint>")
	}
	id := level + "\x00" + text
	g := s.index[id]
	if g == nil {
		g = &startGroup{level: level, text: text}
		s.index[id] = g
		s.groups = append(s.groups, g)
	}
	if len(g.keys) == 0 || g.keys[len(g.keys)-1] != s.key {
		g.keys = append(g.keys, s.key)
	}
	g.lines = append(g.lines, message)
}

// flush — сводные строки в порядке первого появления; дальше строки идут в журнал без изменений.
func (s *startLog) flush() {
	s.mu.Lock()
	groups := s.groups
	s.groups, s.index, s.done = nil, nil, true
	s.mu.Unlock()
	for _, g := range groups {
		if len(g.lines) == 1 {
			s.out.Log(g.level, g.lines[0])
			continue
		}
		for _, l := range g.lines {
			s.out.Log(engine.LevelDebug, l)
		}
		s.out.Log(g.level, summaryLine(g))
	}
}

// summaryLine — «tunnel start: <текст> [×строк, входов N: a, b, … +K]».
func summaryLine(g *startGroup) string {
	shown := g.keys
	more := ""
	if len(shown) > startLogShownKeys {
		more = fmt.Sprintf(" +%d more (debug level)", len(shown)-startLogShownKeys)
		shown = shown[:startLogShownKeys]
	}
	return fmt.Sprintf("tunnel start: %s [×%d, endpoints %d: %s%s]", g.text, len(g.lines), len(g.keys),
		strings.Join(shown, ", "), more)
}
