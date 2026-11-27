package winsvc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreinfo"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// schema — contract/ipc/ipc-v1.schema.json (общая схема с интерфейсом, contract/ipc/README.md).
type schema struct {
	Protocol int `json:"x-protocol"`
	MaxFrame int `json:"x-max-frame"`
	// Пределы запросов клиента (MaxHelloFrame, MaxRequestFrame, MaxRequestFrameFor, MaxStartFeedBytes, RequestBudget).
	MaxHello   int               `json:"x-max-hello-frame"`
	MaxRequest int               `json:"x-max-request-frame"`
	ByMethod   map[string]int    `json:"x-max-request-frame-by-method"`
	StartFeed  int               `json:"x-max-start-feed-bytes"`
	Budget     int               `json:"x-request-budget"`
	Pipes      map[string]string `json:"x-pipes"`
	Defs       map[string]struct {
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
// события, коды ошибок, поля сообщений (hello, status с состоянием VPN, варианты, движки, параметры и ответы команд,
// идентификатор устройства, лента, журнал) и значения состояний, kill switch и owner.
func TestContractMatchesCode(t *testing.T) {
	s := readSchema(t)
	if s.Protocol != ProtocolVersion || s.MaxFrame != MaxFrame {
		t.Errorf("schema protocol %d, max frame %d; code %d, %d", s.Protocol, s.MaxFrame, ProtocolVersion, MaxFrame)
	}
	if s.MaxHello != MaxHelloFrame || s.MaxRequest != MaxRequestFrame || s.Budget != RequestBudget {
		t.Errorf("schema hello %d, request %d, budget %d; code %d, %d, %d", s.MaxHello, s.MaxRequest, s.Budget,
			MaxHelloFrame, MaxRequestFrame, RequestBudget)
	}
	if s.StartFeed != MaxStartFeedBytes {
		t.Errorf("schema start feed limit %d, code %d", s.StartFeed, MaxStartFeedBytes)
	}
	for _, m := range Methods {
		want := MaxRequestFrameFor(m)
		got, ok := s.ByMethod[m]
		switch {
		case m == MethodHello:
			// Предел hello — x-max-hello-frame.
		case want != MaxRequestFrame && got != want:
			t.Errorf("schema request limit of %s: %d, code %d", m, got, want)
		case want == MaxRequestFrame && ok:
			t.Errorf("schema has a request limit for %s (%d), code uses the common %d", m, got, MaxRequestFrame)
		}
	}
	if s.Pipes["cmd"] != CmdPipe || s.Pipes["events"] != EventsPipe {
		t.Errorf("schema pipes %v", s.Pipes)
	}
	for def, code := range map[string][]string{"method": Methods, "eventName": Events, "errorCode": ErrorCodes} {
		if got := sorted(s.Defs[def].Enum); !slices.Equal(got, sorted(code)) {
			t.Errorf("%s: schema %v, code %v", def, got, sorted(code))
		}
	}
	for def, v := range map[string]any{
		"helloParams": HelloParams{}, "helloResult": HelloResult{}, "error": Error{},
		"status": Status{}, "engine": coreinfo.Engine{}, "variant": service.Variant{},
		"deviceSetParams": DeviceSetParams{}, "wgKeyParams": WGKeyParams{}, "wgKeyResult": WGKeyResult{},
		"deviceIdResult": DeviceIDResult{}, "feedResult": service.FeedView{}, "logResult": LogResult{},
		"logRetentionParams": LogRetentionParams{}, "logRetentionResult": LogRetentionResult{}, "feedStartParams": FeedStartParams{},
		"bootConnectParams": BootConnectParams{}, "bootConnectResult": BootConnectResult{},
		"updateCheckParams": UpdateCheckParams{}, "updateInstallParams": UpdateInstallParams{}, "updateRelease": UpdateRelease{},
		"updateState": UpdateState{}, "settingsApply": service.SettingsApply{}, "directNet": DirectNet{},
	} {
		fields := jsonFields(reflect.TypeOf(v))
		props := make([]string, 0, len(s.Defs[def].Properties))
		for p := range s.Defs[def].Properties {
			props = append(props, p)
		}
		if !slices.Equal(sorted(fields), sorted(props)) {
			t.Errorf("%s: code fields %v, schema properties %v", def, sorted(fields), sorted(props))
		}
	}
	for field, want := range map[string][]string{"state": service.States, "kill_switch": service.KillSwitches,
		"kill_switch_reason": service.HoldReasons, "owner": OwnerRelations} {
		if got := enumOf(t, s.Defs["status"].Properties[field]); !slices.Equal(sorted(got), sorted(want)) {
			t.Errorf("status %s in the schema: %v, code %v", field, got, want)
		}
	}
	if got := enumOf(t, s.Defs["settingsApply"].Properties["result"]); !slices.Equal(sorted(got), sorted(service.ApplyResults)) {
		t.Errorf("settings apply results in the schema: %v, code %v", got, service.ApplyResults)
	}
	if got := enumOf(t, s.Defs["directNet"].Properties["result"]); !slices.Equal(sorted(got), sorted(DirectResults)) {
		t.Errorf("direct network check results in the schema: %v, code %v", got, DirectResults)
	}
	var blockers struct {
		MaxItems int `json:"maxItems"`
	}
	if err := json.Unmarshal(s.Defs["directNet"].Properties["blockers"], &blockers); err != nil || blockers.MaxItems != DirectMaxBlockers {
		t.Errorf("direct network check blockers in the schema: maxItems %d (%v), code %d", blockers.MaxItems, err, DirectMaxBlockers)
	}
	if got := enumOf(t, s.Defs["updateState"].Properties["phase"]); !slices.Equal(sorted(got), sorted(UpdatePhases)) {
		t.Errorf("update phases in the schema: %v, code %v", got, UpdatePhases)
	}
}

// jsonFields — имена полей JSON типа (теги json; встроенные структуры — их поля).
func jsonFields(t reflect.Type) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			out = append(out, jsonFields(f.Type)...)
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		out = append(out, name)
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
