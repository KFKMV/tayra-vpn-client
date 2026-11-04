package winsvc

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/releaselist"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Векторы — core/releaselist/testdata (подписаны releasesign тестовым ключом): beta 0.9.3 (34), установщик — байты
// «installer of 0.9.3»; stable 0.9.4 (35) — «signed installer of 0.9.4».
const testListKey = "fQ1XV/HRfckxF5Q0EXtBv+tF2DLOVED+YmXGMv+MVjc="

var (
	betaInstaller   = []byte("installer of 0.9.3")
	stableInstaller = []byte("signed installer of 0.9.4")
)

// fakeOrigins — dl.tayravpn.com и резервное хранилище в одном httptest: Transport переписывает хост. Ответы задаёт
// тест (handler по имени хоста и пути); запросы записываются.
type fakeOrigins struct {
	mu      sync.Mutex
	srv     *httptest.Server
	handler func(host string, w http.ResponseWriter, r *http.Request)
	got     []string
}

func newOrigins(t *testing.T, h func(host string, w http.ResponseWriter, r *http.Request)) *fakeOrigins {
	f := &fakeOrigins{handler: h}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Test-Host")
		f.mu.Lock()
		line := host + r.URL.Path
		if rg := r.Header.Get("Range"); rg != "" {
			line += " " + rg
		}
		f.got = append(f.got, line)
		f.mu.Unlock()
		f.handler(host, w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOrigins) RoundTrip(r *http.Request) (*http.Response, error) {
	u, err := url.Parse(f.srv.URL)
	if err != nil {
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.Header.Set("X-Test-Host", r.URL.Host)
	r2.URL.Scheme, r2.URL.Host = u.Scheme, u.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func (f *fakeOrigins) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func listVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "releaselist", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeLaunch — запуск установщика без процесса: открыть файл, проверить (check), записать путь и параметры.
type fakeLaunch struct {
	mu     sync.Mutex
	path   string
	args   []string
	failed error
}

func (l *fakeLaunch) launch(path string, args []string, check InstallerCheck) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close() // только чтение в тесте
	if err := check(f); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed != nil {
		return l.failed
	}
	l.path, l.args = path, args
	return nil
}

type updHarness struct {
	u      *Updater
	log    *memLog
	store  *service.MemStore
	launch *fakeLaunch
	dir    string
}

func newUpdHarness(t *testing.T, o *fakeOrigins, mirror string, installed int64, auth AuthenticodeCheck) *updHarness {
	t.Helper()
	keys, err := ParseReleaseListKeys(testListKey)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseReleaseMirror(mirror)
	if err != nil {
		t.Fatal(err)
	}
	h := &updHarness{log: &memLog{}, store: &service.MemStore{}, launch: &fakeLaunch{}, dir: filepath.Join(t.TempDir(), "update")}
	h.u = NewUpdater(UpdaterConfig{Keys: keys, Mirror: m, Installed: installed, Dir: h.dir, UserAgent: "TayraWindows/test",
		ListTimeout: 5 * time.Second, IdleTimeout: 300 * time.Millisecond, Authenticode: auth, AuthenticodeMode: "if_signed"},
		&http.Client{Transport: o}, h.store, h.log, h.launch.launch)
	h.u.now = func() time.Time { return time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(h.u.Close)
	return h
}

func (h *updHarness) check(t *testing.T, channel string) UpdateState {
	t.Helper()
	if _, err := h.u.Check(channel); err != nil {
		t.Fatalf("check: %v", err)
	}
	h.u.Wait()
	return h.u.State()
}

func (h *updHarness) install(t *testing.T, channel string, code int64) UpdateState {
	t.Helper()
	if _, err := h.u.Install(channel, code); err != nil {
		t.Fatalf("install: %v", err)
	}
	h.u.Wait()
	return h.u.State()
}

func serveFile(w http.ResponseWriter, r *http.Request, body []byte) {
	http.ServeContent(w, r, "f", time.Time{}, strings.NewReader(string(body)))
}

// Обычный путь: список с dl.tayravpn.com, выпуск беты новее своей сборки, установщик в папку службы, проверка под
// дескриптором и запуск с параметрами тихой установки; номер списка сохранён (откат).
func TestUpdaterFlow(t *testing.T) {
	o := newOrigins(t, func(host string, w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/windows/versions.json":
			_, _ = w.Write(listVector(t, "windows-beta.json"))
		case "/windows/tayra-setup-0.9.3-34-unsigned.exe":
			serveFile(w, r, betaInstaller)
		default:
			http.NotFound(w, r)
		}
	})
	h := newUpdHarness(t, o, "", 33, nil)
	var started []string
	h.u.cfg.Started = func(msg string) { started = append(started, msg) }
	if st := h.u.State(); st.Phase != UpdateIdle || st.InstalledCode != 33 {
		t.Fatalf("initial: %+v", st)
	}
	st := h.check(t, releaselist.ChannelStable)
	if st.Phase != UpdateUpToDate || st.Error != nil || st.Release != nil {
		t.Fatalf("stable has no release: %+v", st)
	}
	st = h.check(t, releaselist.ChannelBeta)
	if st.Phase != UpdateAvailable || st.Release == nil || st.Release.VersionCode != 34 || st.Release.Authenticode != "unsigned" ||
		st.Release.Notes["en"] != "First Windows beta.\nSecond line." || st.CheckedAtMS == 0 {
		t.Fatalf("beta: %+v %+v", st, st.Release)
	}
	if b, err := h.store.Load(StoreUpdateSequence); err != nil || string(b) != "1" {
		t.Errorf("sequence: %q %v", b, err)
	}
	if _, err := h.u.Install(releaselist.ChannelBeta, 35); toError(err).Code != CodeUpdateNotAvailable {
		t.Errorf("install another build: %v", err)
	}
	if _, err := h.u.Install(releaselist.ChannelStable, 34); toError(err).Code != CodeUpdateNotAvailable {
		t.Errorf("install from another channel: %v", err)
	}
	st = h.install(t, releaselist.ChannelBeta, 34)
	if st.Phase != UpdateInstalling || st.Error != nil || st.Received != int64(len(betaInstaller)) {
		t.Fatalf("install: %+v %v", st, st.Error)
	}
	want := filepath.Join(h.dir, "tayra-setup-0.9.3-34-unsigned.exe")
	if h.launch.path != want || !slices.Contains(h.launch.args, "/VERYSILENT") ||
		!slices.Contains(h.launch.args, "/LOG="+filepath.Join(h.dir, InstallLogName)) {
		t.Errorf("launch: %s %v", h.launch.path, h.launch.args)
	}
	if b, err := os.ReadFile(want); err != nil || string(b) != string(betaInstaller) {
		t.Errorf("installer file: %q %v", b, err)
	}
	if len(started) != 1 || !strings.Contains(started[0], "0.9.3 (34) is started") {
		t.Errorf("event of the started installer: %q", started)
	}
	for _, line := range []string{"only the primary can be asked", "version list 1 accepted from the primary", "is available in beta",
		"authenticode) is not checked in this build", "installer of 0.9.3 (34) started"} {
		if !strings.Contains(h.log.text(), line) {
			t.Errorf("log lacks %q:\n%s", line, h.log.text())
		}
	}
	// Действие идёт или уже идёт установка — новое отвергается с кодом.
	if _, err := h.u.Check(releaselist.ChannelBeta); err != nil {
		t.Errorf("check after the installer started: %v", err)
	}
	h.u.Wait()
	// Старый список (откат номера) не принимается.
	if err := h.store.Save(StoreUpdateSequence, []byte("5")); err != nil {
		t.Fatal(err)
	}
	if st := h.check(t, releaselist.ChannelBeta); st.Error == nil || st.Error.Code != releaselist.CodeListRollback {
		t.Errorf("rollback: %+v", st.Error)
	}
}

// Основной адрес не отвечает — резервное хранилище (список и файл); сломанный файл — код и удаление; обрыв посреди
// файла — следующий источник продолжает по Range.
func TestUpdaterMirrorAndResume(t *testing.T) {
	var cut bool
	o := newOrigins(t, func(host string, w http.ResponseWriter, r *http.Request) {
		switch {
		case host == "dl.tayravpn.com" && r.URL.Path == "/windows/versions.json":
			http.Error(w, "down", http.StatusBadGateway)
		case host == "dl.tayravpn.com":
			// Первые 5 байт и обрыв (Content-Length больше, чем пришло).
			w.Header().Set("Content-Length", fmt.Sprint(len(stableInstaller)))
			_, _ = w.Write(stableInstaller[:5])
			cut = true
		case r.URL.Path == "/base/windows/versions.json":
			_, _ = w.Write(listVector(t, "windows-both.json"))
		case r.URL.Path == "/base/windows/tayra-setup-0.9.4-35.exe":
			serveFile(w, r, stableInstaller)
		default:
			http.NotFound(w, r)
		}
	})
	var authPath string
	h := newUpdHarness(t, o, "https://mirror.example/base", 34, func(path string, e releaselist.Entry) error {
		authPath = path
		return nil
	})
	st := h.check(t, releaselist.ChannelStable)
	if st.Phase != UpdateAvailable || st.Release.VersionCode != 35 {
		t.Fatalf("stable via the mirror: %+v %v", st, st.Error)
	}
	st = h.install(t, releaselist.ChannelStable, 35)
	if st.Phase != UpdateInstalling || !st.FromMirror || !cut || authPath == "" {
		t.Fatalf("install via the mirror: %+v %v (cut %t, auth %q)", st, st.Error, cut, authPath)
	}
	reqs := strings.Join(o.requests(), "\n")
	if !strings.Contains(reqs, "mirror.example/base/windows/tayra-setup-0.9.4-35.exe bytes=5-") {
		t.Errorf("resume from byte 5 on the mirror:\n%s", reqs)
	}
	for _, line := range []string{"the version list from the primary is not accepted (update_list_unavailable: HTTP 502): trying the mirror",
		"version list 2 accepted from the mirror", "continues the download from byte 5"} {
		if !strings.Contains(h.log.text(), line) {
			t.Errorf("log lacks %q:\n%s", line, h.log.text())
		}
	}
	if strings.Contains(h.log.text(), "mirror.example") {
		t.Error("the mirror address is in the log")
	}
}

// Отказы: не тот SHA-256 (файл удалён, фаза — available), подпись не прошла, запуск не удался; без ключей — off.
func TestUpdaterRefusals(t *testing.T) {
	body := []byte("installer of 0.9.X")
	o := newOrigins(t, func(host string, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/windows/versions.json" {
			_, _ = w.Write(listVector(t, "windows-beta.json"))
			return
		}
		serveFile(w, r, body)
	})
	h := newUpdHarness(t, o, "", 33, nil)
	h.check(t, releaselist.ChannelBeta)
	st := h.install(t, releaselist.ChannelBeta, 34)
	if st.Phase != UpdateAvailable || st.Error == nil || st.Error.Code != CodeUpdateHashMismatch || h.launch.path != "" {
		t.Fatalf("hash mismatch: %+v %v", st, st.Error)
	}
	if files, _ := os.ReadDir(h.dir); len(files) != 0 {
		t.Errorf("files left after a hash mismatch: %v", files)
	}
	body = betaInstaller
	h.launch.failed = errorf(CodeUpdateInstallerFailed, "CreateProcess: access denied")
	if st := h.install(t, releaselist.ChannelBeta, 34); st.Error == nil || st.Error.Code != CodeUpdateInstallerFailed || st.Phase != UpdateAvailable {
		t.Errorf("launch failed: %+v %v", st, st.Error)
	}
	h2 := newUpdHarness(t, o, "", 33, func(string, releaselist.Entry) error {
		return errorf(CodeUpdateSignatureInvalid, "not signed by the publisher")
	})
	h2.check(t, releaselist.ChannelBeta)
	if st := h2.install(t, releaselist.ChannelBeta, 34); st.Error == nil || st.Error.Code != CodeUpdateSignatureInvalid {
		t.Errorf("signature: %+v", st.Error)
	}
	off := NewUpdater(UpdaterConfig{Installed: 33}, &http.Client{Transport: o}, &service.MemStore{}, &memLog{}, nil)
	if off.State().Phase != UpdateOff || !strings.Contains(strings.Join(off.LogLines(), "\n"), "off: no release list keys") {
		t.Errorf("no keys: %+v %v", off.State(), off.LogLines())
	}
	if _, err := off.Check(releaselist.ChannelBeta); toError(err).Code != CodeUpdateOff {
		t.Errorf("check without keys: %v", err)
	}
	keys, _ := ParseReleaseListKeys(testListKey)
	dev := NewUpdater(UpdaterConfig{Keys: keys}, &http.Client{Transport: o}, &service.MemStore{}, &memLog{}, nil)
	if dev.State().Phase != UpdateOff || !strings.Contains(strings.Join(dev.LogLines(), "\n"), "not from CI") {
		t.Errorf("dev build: %+v", dev.State())
	}
	if _, err := h.u.Check("nightly"); toError(err).Code != CodeFrameInvalid {
		t.Errorf("unknown channel: %v", err)
	}
}

// Отмена загрузки: фаза — available, частичный файл удалён; простой источника — update_download_failed.
func TestUpdaterCancelAndIdle(t *testing.T) {
	release := make(chan struct{})
	o := newOrigins(t, func(host string, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/windows/versions.json" {
			_, _ = w.Write(listVector(t, "windows-beta.json"))
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(betaInstaller)))
		_, _ = w.Write(betaInstaller[:3])
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	h := newUpdHarness(t, o, "", 33, nil)
	h.check(t, releaselist.ChannelBeta)
	if _, err := h.u.Install(releaselist.ChannelBeta, 34); err != nil {
		t.Fatal(err)
	}
	if _, err := h.u.Install(releaselist.ChannelBeta, 34); toError(err).Code != CodeUpdateBusy {
		t.Errorf("second install: %v", err)
	}
	for h.u.State().Received < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	h.u.Cancel()
	h.u.Wait()
	if st := h.u.State(); st.Phase != UpdateAvailable || st.Error != nil {
		t.Errorf("cancelled: %+v %v", st, st.Error)
	}
	if files, _ := os.ReadDir(h.dir); len(files) != 0 {
		t.Errorf("files left after cancel: %v", files)
	}
	st := h.install(t, releaselist.ChannelBeta, 34)
	if st.Error == nil || st.Error.Code != CodeUpdateDownloadFailed || !strings.Contains(st.Error.Message, "no data for 300ms") {
		t.Errorf("idle source: %+v", st.Error)
	}
}

func TestInstallerCommandLine(t *testing.T) {
	args := InstallerArgs(`C:\ProgramData\Tayra\update\install.log`)
	got := CommandLine(`C:\ProgramData\Tayra\update\tayra-setup-0.9.3-34-unsigned.exe`, args)
	want := `C:\ProgramData\Tayra\update\tayra-setup-0.9.3-34-unsigned.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /NOCANCEL /SP- ` +
		`/CLOSEAPPLICATIONS /NORESTARTAPPLICATIONS /LOG=C:\ProgramData\Tayra\update\install.log /TAYRAUPDATE`
	if got != want {
		t.Errorf("command line:\n%s\nwant\n%s", got, want)
	}
	for in, out := range map[string]string{
		`C:\Program Data\x.exe`: `"C:\Program Data\x.exe"`, `/LOG=C:\a b\`: `"/LOG=C:\a b\\"`, `a"b`: `"a\"b"`, ``: `""`,
		`a\\"b`: `"a\\\\\"b"`,
	} {
		if e := escapeArg(in); e != out {
			t.Errorf("escapeArg(%q) = %s, want %s", in, e, out)
		}
	}
}

func TestBuildCodeAndMirror(t *testing.T) {
	for build, want := range map[string]int64{"0.9.3+34": 34, "0.9.3+34-abcdef0": 34, "dev": 0, "0.9.3": 0, "0.9.3+0": 0, "0.9.3+34-xyz": 0} {
		got, err := BuildCode(build)
		if got != want || (want == 0) != (err != nil) {
			t.Errorf("BuildCode(%q) = %d, %v", build, got, err)
		}
	}
	if u, err := ParseReleaseMirror("https://storage.example/tayra"); err != nil || u.String() != "https://storage.example/tayra/" {
		t.Errorf("mirror: %v %v", u, err)
	}
	for _, bad := range []string{"http://storage.example/", "https://storage.example/?a=1", "https://u@storage.example/", "nonsense"} {
		if _, err := ParseReleaseMirror(bad); err == nil || strings.Contains(err.Error(), "storage.example") {
			t.Errorf("mirror %q: %v", bad, err)
		}
	}
	if u, err := ParseReleaseMirror(""); u != nil || err != nil {
		t.Errorf("no mirror: %v %v", u, err)
	}
}

// Новая служба после установки: хвост журнала установщика — в журнал службы, файлы папки загрузки — прочь.
func TestCleanupUpdates(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	for i := range 50 {
		lines = append(lines, fmt.Sprintf("2026-11-05 10:00:%02d.000   line %d", i, i))
	}
	for name, body := range map[string]string{InstallLogName: strings.Join(lines, "\r\n") + "\r\n", "tayra-setup.exe": "x", "a.part": "y"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := &memLog{}
	CleanupUpdates(dir, l)
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Errorf("left: %v", files)
	}
	text := l.text()
	if !strings.Contains(text, "last 40 lines") || !strings.Contains(text, "installer: 2026-11-05 10:00:49.000   line 49") ||
		strings.Contains(text, "line 9\n") || !strings.Contains(text, "3 file(s) of the update folder removed") {
		t.Errorf("log:\n%s", text)
	}
	CleanupUpdates(filepath.Join(dir, "missing"), l)
}

// Режим подписи: неподписанная сборка — проверки клиента нет, неподписанный выпуск — без Authenticode, подписанный —
// сертификат из списка; подписанная — только подписанный выпуск своего издателя; своя подпись не проверилась — отказ
// всем; неизвестный режим — как подписанный.
func TestSigningModes(t *testing.T) {
	own := Signer{Subject: "CN=Tayra Digital LLP,O=Tayra Digital LLP,C=KZ", CertSHA256: strings.Repeat("aa", 32)}
	files := map[string]Signer{`C:\svc.exe`: own, `C:\Tayra.exe`: own,
		`C:\other.exe`: {Subject: "CN=Someone Else", CertSHA256: strings.Repeat("bb", 32)},
		`C:\setup.exe`: {Subject: own.Subject, CertSHA256: strings.Repeat("cc", 32)}}
	verify := func(p string) (Signer, error) {
		s, ok := files[p]
		if !ok {
			return Signer{}, errors.New("no signature")
		}
		return s, nil
	}
	signedEntry := releaselist.Entry{Authenticode: releaselist.AuthenticodeSigned, SigningCertSHA256: strings.Repeat("cc", 32)}
	unsignedEntry := releaselist.Entry{Authenticode: releaselist.AuthenticodeUnsigned}

	u := NewSigning(SigningUnsigned, `C:\svc.exe`, verify)
	if u.Signed || u.ClientCheck() != nil || u.AuthenticodeMode() != "if_signed" ||
		!strings.HasPrefix(u.LogLine(), "unsigned build: publisher not checked") {
		t.Errorf("unsigned: %+v %s", u, u.LogLine())
	}
	if err := u.InstallerCheck()(`C:\anything.exe`, unsignedEntry); err != nil {
		t.Errorf("unsigned build, unsigned release: %v", err)
	}
	if err := u.InstallerCheck()(`C:\setup.exe`, signedEntry); err != nil {
		t.Errorf("unsigned build, signed release: %v", err)
	}
	if err := u.InstallerCheck()(`C:\other.exe`, signedEntry); toError(err).Code != CodeUpdateSignatureInvalid {
		t.Errorf("unsigned build, signed release with another certificate: %v", err)
	}

	s := NewSigning(SigningSigned, `C:\svc.exe`, verify)
	if !s.Signed || s.OwnErr != nil || !strings.Contains(s.LogLine(), "Tayra Digital LLP") || s.AuthenticodeMode() != "required" {
		t.Fatalf("signed: %+v", s)
	}
	cc := s.ClientCheck()
	if err := cc(`C:\Tayra.exe`); err != nil {
		t.Errorf("own client: %v", err)
	}
	if err := cc(`C:\other.exe`); err == nil || !strings.Contains(err.Error(), "not by the publisher") {
		t.Errorf("foreign client: %v", err)
	}
	if err := cc(`C:\unsigned.exe`); err == nil {
		t.Error("unsigned client: want an error")
	}
	if err := s.InstallerCheck()(`C:\setup.exe`, signedEntry); err != nil {
		t.Errorf("signed build, signed release: %v", err)
	}
	if err := s.InstallerCheck()(`C:\setup.exe`, unsignedEntry); toError(err).Code != CodeUpdateSignatureInvalid {
		t.Errorf("signed build, unsigned release: %v", err)
	}
	p := ClientPolicy{Image: `C:\Tayra.exe`, Tool: `C:\svc.exe`, Publisher: cc}
	id := ClientIdentity{Image: `C:\Tayra.exe`, ProcessSession: 2, TokenSession: 2, TokenUser: "S-1-5-21-1", SessionUser: "S-1-5-21-1",
		Level: LevelIdentification}
	if err := p.Check(id); err != nil {
		t.Errorf("policy with the publisher: %v", err)
	}
	p.Image = `C:\other.exe`
	id.Image = `C:\other.exe`
	if err := p.Check(id); err == nil {
		t.Error("policy: a client of another publisher is accepted")
	}

	broken := NewSigning(SigningSigned, `C:\missing.exe`, verify)
	if broken.OwnErr == nil || broken.ClientCheck()(`C:\Tayra.exe`) == nil ||
		toError(broken.InstallerCheck()(`C:\setup.exe`, signedEntry)).Code != CodeUpdateSignatureInvalid {
		t.Errorf("own signature not verified: %+v", broken)
	}
	typo := NewSigning("sigend", `C:\svc.exe`, verify)
	if !typo.Signed || !strings.Contains(typo.LogLine(), "unknown") {
		t.Errorf("unknown mode: %+v", typo)
	}
}

type fakeSink struct {
	got  []string
	fail bool
}

func (f *fakeSink) rec(kind string, id uint32, msg string) error {
	if f.fail {
		return errors.New("event log is full")
	}
	f.got = append(f.got, fmt.Sprintf("%s %d %s", kind, id, msg))
	return nil
}
func (f *fakeSink) Info(id uint32, msg string) error    { return f.rec("info", id, msg) }
func (f *fakeSink) Warning(id uint32, msg string) error { return f.rec("warning", id, msg) }
func (f *fakeSink) Error(id uint32, msg string) error   { return f.rec("error", id, msg) }

// Журнал событий Windows: события с номером и текстом без параметров серверов; сбой записи — строка service.log.
func TestEventLog(t *testing.T) {
	sink := &fakeSink{}
	l := &memLog{}
	ev := EventLog{Sink: sink, Log: l}
	ev.Info(EventServiceStarted, "Tayra VPN service 0.9.3+34 started (unsigned)")
	ev.Error(EventKillSwitchError, "wfp: dial 203.0.113.7:443 refused")
	if len(sink.got) != 2 || sink.got[0] != "info 1 Tayra VPN service 0.9.3+34 started (unsigned)" ||
		strings.Contains(sink.got[1], "203.0.113.7") || !strings.HasPrefix(sink.got[1], "error 102 ") {
		t.Errorf("events: %q", sink.got)
	}
	sink.fail = true
	ev.Warning(EventStopFailed, "stop: x")
	if !strings.Contains(l.text(), "is not written: event log is full") {
		t.Errorf("failed write: %s", l.text())
	}
	EventLog{Log: l}.Info(EventServiceStopped, "stopped")
	if !strings.Contains(l.text(), "windows event log is not open") {
		t.Errorf("no sink: %s", l.text())
	}
}
