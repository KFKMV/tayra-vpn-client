package winsvc

import (
	"errors"
	"strings"
	"testing"
)

type fakeHive struct {
	values map[string]string // path\name → значение
	failOn string
}

func (h *fakeHive) ReadString(path, name string) (string, bool, error) {
	v, ok := h.values[path+`\`+name]
	return v, ok, nil
}

func (h *fakeHive) DeleteValue(path, name string) (bool, error) {
	if h.failOn == path {
		return false, errors.New("access denied")
	}
	_, ok := h.values[path+`\`+name]
	delete(h.values, path+`\`+name)
	return ok, nil
}

type fakeHives struct {
	profiles []UserProfile
	hives    map[string]*fakeHive
	loaded   map[string]bool
	openErr  map[string]error
	closed   []string
}

func (f *fakeHives) Profiles() ([]UserProfile, error) { return f.profiles, nil }

func (f *fakeHives) Open(p UserProfile) (UserHive, bool, func() error, error) {
	if err := f.openErr[p.SID]; err != nil {
		return nil, false, nil, err
	}
	return f.hives[p.SID], f.loaded[p.SID], func() error { f.closed = append(f.closed, p.SID); return nil }, nil
}

// Удаление программы убирает запись автозапуска у всех пользователей (вход выполнен и нет), только свою; системные
// профили пропускаются; неоткрывшийся профиль — строка вывода, не отказ.
func TestRemoveAutostartAllUsers(t *testing.T) {
	app := `C:\Program Files\Tayra\Tayra.exe`
	run := RunKey + `\` + AutostartValue
	approved := StartupApprovedKey + `\` + AutostartValue
	f := &fakeHives{
		profiles: []UserProfile{{SID: "S-1-5-18"}, {SID: "S-1-5-21-1-1001"}, {SID: "S-1-5-21-1-1002"}, {SID: "S-1-5-21-1-1003"},
			{SID: "S-1-5-21-1-1004"}, {SID: "S-1-5-21-1-1005"}},
		hives: map[string]*fakeHive{
			"S-1-5-21-1-1001": {values: map[string]string{run: `"c:\program files\tayra\TAYRA.EXE" --tray`, approved: "\x03"}},
			"S-1-5-21-1-1002": {values: map[string]string{run: `"D:\Portable\Tayra.exe" --tray`}},
			"S-1-5-21-1-1003": {values: map[string]string{}},
			"S-1-5-21-1-1005": {values: map[string]string{run: `"C:\Program Files\Tayra\Tayra.exe" --tray`}, failOn: StartupApprovedKey},
		},
		loaded:  map[string]bool{"S-1-5-21-1-1001": true},
		openErr: map[string]error{"S-1-5-21-1-1004": errors.New("NTUSER.DAT is in use")},
	}
	var out []string
	removed, failed, err := RemoveAutostartAllUsers(f, app, func(s string) { out = append(out, s) })
	if err != nil || removed != 2 || failed != 2 {
		t.Fatalf("removed %d failed %d err %v\n%s", removed, failed, err, strings.Join(out, "\n"))
	}
	if len(f.hives["S-1-5-21-1-1001"].values) != 0 {
		t.Errorf("signed-in user: %v", f.hives["S-1-5-21-1-1001"].values)
	}
	if _, kept := f.hives["S-1-5-21-1-1002"].values[run]; !kept {
		t.Error("an entry of another Tayra copy must be kept")
	}
	text := strings.Join(out, "\n")
	for _, want := range []string{"S-1-5-21-1-1001 (signed in): the entry removed", "points to another file, kept",
		"S-1-5-21-1-1004: NTUSER.DAT is in use", "2 entr(ies) of Tayra removed, 2 profile(s) not opened"} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "S-1-5-18") {
		t.Error("system profiles are not opened")
	}
	if strings.Join(f.closed, ",") != "S-1-5-21-1-1001,S-1-5-21-1-1002,S-1-5-21-1-1003,S-1-5-21-1-1005" {
		t.Errorf("every opened hive is released: %v", f.closed)
	}
	for cmd, want := range map[string]bool{
		`"C:\Program Files\Tayra\Tayra.exe" --tray`: true, `C:\Program Files\Tayra\Tayra.exe`: false,
		`"C:\Program Files\Tayra\Tayra.exe`: false, `C:/Program Files/Tayra/Tayra.exe`: false, `"C:/Program Files/Tayra/Tayra.exe"`: true,
	} {
		if isOurAutostart(cmd, app) != want {
			t.Errorf("isOurAutostart(%q) != %t", cmd, want)
		}
	}
}
