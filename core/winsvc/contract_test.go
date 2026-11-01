package winsvc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreinfo"
)

// schema — contract/ipc/ipc-v1.schema.json (общая схема с интерфейсом, contract/ipc/README.md).
type schema struct {
	Protocol int               `json:"x-protocol"`
	MaxFrame int               `json:"x-max-frame"`
	Pipes    map[string]string `json:"x-pipes"`
	Defs     map[string]struct {
		Enum       []string                   `json:"enum"`
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	} `json:"$defs"`
}

func readSchema(t *testing.T) schema {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contract", "ipc", "ipc-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s schema
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestContractMatchesCode — схема канала и код службы одни и те же: версия, предел кадра, имена каналов, методы,
// события, коды ошибок и поля ответов hello и status.
func TestContractMatchesCode(t *testing.T) {
	s := readSchema(t)
	if s.Protocol != ProtocolVersion || s.MaxFrame != MaxFrame {
		t.Errorf("schema protocol %d, max frame %d; code %d, %d", s.Protocol, s.MaxFrame, ProtocolVersion, MaxFrame)
	}
	if s.Pipes["cmd"] != CmdPipe || s.Pipes["events"] != EventsPipe {
		t.Errorf("schema pipes %v", s.Pipes)
	}
	for def, code := range map[string][]string{"method": Methods, "eventName": Events, "errorCode": ErrorCodes} {
		if got := sorted(s.Defs[def].Enum); !slices.Equal(got, sorted(code)) {
			t.Errorf("%s: schema %v, code %v", def, got, sorted(code))
		}
	}
	engines, err := coreinfo.Engines()
	if err != nil {
		t.Fatal(err)
	}
	for def, v := range map[string]any{
		"helloParams": HelloParams{}, "helloResult": HelloResult{}, "error": Error{},
		"status": Status{Engines: []coreinfo.Engine{}}, "engine": engines[1],
	} {
		fields := jsonFields(t, v)
		props := make([]string, 0, len(s.Defs[def].Properties))
		for p := range s.Defs[def].Properties {
			props = append(props, p)
		}
		if !slices.Equal(sorted(fields), sorted(props)) {
			t.Errorf("%s: code fields %v, schema properties %v", def, sorted(fields), sorted(props))
		}
	}
	if got := s.Defs["status"].Properties["state"]; !reflect.DeepEqual(enumOf(t, got), []string{StateDisconnected}) {
		t.Errorf("status states in the schema: %s", got)
	}
}

func jsonFields(t *testing.T, v any) []string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func enumOf(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var v struct {
		Enum []string `json:"enum"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Enum
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return out
}
