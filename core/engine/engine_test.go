package engine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// TestRegistry — два адаптера на один engine — ошибка; незнакомый engine — engine_unsupported; заглушка отвечает
// engine_not_built своему профилю и profile_unsupported чужому.
func TestRegistry(t *testing.T) {
	stub := Stub{Desc: Info{Name: "a", Engines: []string{"x"}, Profiles: []string{"p"}, Module: "m", Version: "v"}}
	if _, err := NewRegistry(stub, Stub{Desc: Info{Name: "b", Engines: []string{"x"}}}); err == nil {
		t.Error("duplicate engine accepted")
	}
	r, err := NewRegistry(stub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Lookup("future-engine"); coreerr.Code(err) != coreerr.EngineUnsupported {
		t.Errorf("unknown engine: %v", err)
	}
	if code := coreerr.Code(r.Check(nativev1.Endpoint{Engine: "x", Profile: "p"})); code != coreerr.EngineNotBuilt {
		t.Errorf("stub profile: %q", code)
	}
	if code := coreerr.Code(r.Check(nativev1.Endpoint{Engine: "x", Profile: "q"})); code != coreerr.ProfileUnsupported {
		t.Errorf("stub other profile: %q", code)
	}
}

// TestRegistryTakeover — замена (Info.Takes) забирает только свои транспорты; без транспортов или причины и две замены
// одного входа — ошибка реестра.
func TestRegistryTakeover(t *testing.T) {
	x := Stub{Desc: Info{Name: "x", Engines: []string{"x"}, Profiles: []string{"p"}}}
	take := Takeover{Engine: "x", Profile: "p", Networks: []string{"ws"}, Reason: "bug"}
	y := Stub{Desc: Info{Name: "y", Engines: []string{"y"}, Profiles: []string{"p"}, Takes: []Takeover{take}}}
	r, err := NewRegistry(x, y)
	if err != nil {
		t.Fatal(err)
	}
	ws := nativev1.Endpoint{Engine: "x", Profile: "p", Endpoint: nativev1.Connection{Network: "ws"}}
	a, tk, err := r.Route(ws)
	if err != nil || a.Info().Name != "y" || tk == nil || tk.Reason != "bug" {
		t.Errorf("ws: %v %+v %v", a, tk, err)
	}
	if err := CheckProfile(y.Info(), ws); err != nil {
		t.Errorf("taken endpoint: %v", err)
	}
	xh := ws
	xh.Endpoint.Network = "xhttp"
	if a, tk, err := r.Route(xh); err != nil || a.Info().Name != "x" || tk != nil {
		t.Errorf("xhttp: %v %+v %v", a, tk, err)
	}
	if code := coreerr.Code(CheckProfile(y.Info(), xh)); code != coreerr.ProfileUnsupported {
		t.Errorf("not taken endpoint: %q", code)
	}
	for name, ts := range map[string][]Takeover{
		"no networks": {{Engine: "x", Profile: "p", Reason: "bug"}},
		"no reason":   {{Engine: "x", Profile: "p", Networks: []string{"ws"}}},
		"twice":       {take, take},
	} {
		z := Stub{Desc: Info{Name: "z", Engines: []string{"z"}, Takes: ts}}
		if _, err := NewRegistry(x, z); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestVersionsDocumented — версии и лицензии ядер в коде совпадают с таблицей docs/02-engines.md. В архиве исходников
// выпуска (tool/source-archive.sh) внутренней документации нет: там — пропуск с причиной, а в репозитории (есть .git)
// нет файла — ошибка.
func TestVersionsDocumented(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "02-engines.md"))
	if errors.Is(err, fs.ErrNotExist) {
		if _, gerr := os.Stat(filepath.Join("..", "..", ".git")); errors.Is(gerr, fs.ErrNotExist) {
			t.Skip("docs/02-engines.md is not in the source archive: engine versions are checked against it in the repository")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, s := range []string{SingBoxModule, SingBoxVersion, SingBoxLicense, XrayModule, XrayVersion, XrayLicense,
		AmneziaWGModule, AmneziaWGVersion, AmneziaWGCommit, AmneziaWGLicense} {
		if !strings.Contains(doc, "`"+s+"`") {
			t.Errorf("docs/02-engines.md does not mention `%s`", s)
		}
	}
}
