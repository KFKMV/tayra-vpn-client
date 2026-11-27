package winsvc

import (
	"errors"
	"strings"
	"testing"
)

// TestClientPolicy — служба принимает только Tayra.exe из своей папки, в интерактивной сессии, от пользователя этой
// сессии, с уровнем «идентификация»; в причине отказа нет SID и полного пути клиента.
func TestClientPolicy(t *testing.T) {
	p := ClientPolicy{Image: `C:\Program Files\Tayra\Tayra.exe`}
	good := ClientIdentity{PID: 100, Image: `c:\program files\tayra\TAYRA.EXE`, ProcessSession: 1, TokenSession: 1,
		TokenUser: "S-1-5-21-1-2-3-1001", Level: LevelIdentification, SessionUser: "S-1-5-21-1-2-3-1001"}
	if err := p.Check(good); err != nil {
		t.Fatalf("good client: %v", err)
	}
	cases := map[string]struct {
		edit func(*ClientIdentity)
		want string
	}{
		"other image":   {func(c *ClientIdentity) { c.Image = `C:\Users\u\Downloads\Tayra.exe` }, "is not"},
		"other name":    {func(c *ClientIdentity) { c.Image = `C:\Program Files\Tayra\evil.exe` }, `"evil.exe"`},
		"session 0":     {func(c *ClientIdentity) { c.ProcessSession, c.TokenSession = 0, 0 }, "session 0"},
		"anonymous":     {func(c *ClientIdentity) { c.Level = LevelAnonymous }, "level anonymous"},
		"impersonation": {func(c *ClientIdentity) { c.Level = LevelImpersonation }, "level impersonation"},
		"token session": {func(c *ClientIdentity) { c.TokenSession = 2 }, "token session 2"},
		"no user":       {func(c *ClientIdentity) { c.SessionUser, c.SessionUserErr = "", errors.New("privilege not held") }, "privilege not held"},
		"other user":    {func(c *ClientIdentity) { c.SessionUser = "S-1-5-21-1-2-3-1002" }, "not the user of session 1"},
		"empty image":   {func(c *ClientIdentity) { c.Image = "" }, "is not"},
	}
	for name, tc := range cases {
		id := good
		tc.edit(&id)
		err := p.Check(id)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "S-1-5-21") || strings.Contains(err.Error(), `Users\u`) {
			t.Errorf("%s: reason has personal data: %v", name, err)
		}
	}
	if err := (ClientPolicy{}).Check(good); err == nil {
		t.Error("policy without an image accepted a client")
	}
	// Команда администратора: свой tayra-service.exe, только с повышением; без Tool в политике — не принимается.
	tp := ClientPolicy{Image: p.Image, Tool: `C:\Program Files\Tayra\tayra-service.exe`}
	tool := good
	tool.Image = `C:\Program Files\Tayra\tayra-service.exe`
	if err := tp.Check(tool); err == nil || !strings.Contains(err.Error(), "not elevated") {
		t.Errorf("not elevated tool: %v", err)
	}
	tool.Elevated = true
	if err := tp.Check(tool); err != nil {
		t.Errorf("elevated tool: %v", err)
	}
	if err := p.Check(tool); err == nil {
		t.Error("policy without a tool accepted the tool")
	}
	tool.SessionUser = "S-1-5-21-1-2-3-1002"
	if err := tp.Check(tool); err == nil {
		t.Error("tool of another user accepted")
	}
}

// TestServiceSID — SID службы по имени, как его выводит Windows (вектор — NT SERVICE\TrustedInstaller).
func TestServiceSID(t *testing.T) {
	if got := ServiceSID("TrustedInstaller"); got != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Fatalf("TrustedInstaller: %s", got)
	}
	if ServiceSID("tayravpn") != ServiceSID(ServiceName) {
		t.Fatal("service sid depends on the case of the name")
	}
}

// TestDefaultsInLog — каждое значение по умолчанию — в строках журнала при запуске (отметка «без подписи» — строка
// режима подписи, TestSigningModes).
func TestDefaultsInLog(t *testing.T) {
	c := Defaults(`C:\ProgramData\Tayra`, `C:\Program Files\Tayra\tayra-service.exe`, false)
	if c.ClientImage != `C:\Program Files\Tayra\Tayra.exe` && !strings.HasSuffix(c.ClientImage, "Tayra.exe") {
		t.Fatalf("client image %s", c.ClientImage)
	}
	text := strings.Join(c.LogLines(), "\n")
	for _, want := range []string{"1048576 bytes per file", "3 old files kept", "hello within 5s",
		"frame limits: service 16777216 bytes, hello 4096", "requests 16384 (feed.start 2097152, its feed 1048576 after base64)",
		"4194304 bytes for request bodies of all connections, body within 10s",
		CmdPipe, EventsPipe, "build " + Build, "ipc protocol 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("log lines lack %q:\n%s", want, text)
		}
	}
}

// TestClientAccept — принятый клиент — Caller: пользователь токена, сессия, команда ли администратора; отказ — без Caller.
func TestClientAccept(t *testing.T) {
	p := ClientPolicy{Image: `C:\Program Files\Tayra\Tayra.exe`, Tool: `C:\Program Files\Tayra\tayra-service.exe`}
	ui := ClientIdentity{PID: 100, Image: `C:\Program Files\Tayra\Tayra.exe`, ProcessSession: 3, TokenSession: 3,
		TokenUser: "S-1-5-21-1-2-3-1001", Level: LevelIdentification, SessionUser: "S-1-5-21-1-2-3-1001"}
	c, err := p.Accept(ui)
	if err != nil || c != (Caller{User: "S-1-5-21-1-2-3-1001", Session: 3}) {
		t.Fatalf("ui: %+v, %v", c, err)
	}
	tool := ui
	tool.Image, tool.Elevated = `C:\Program Files\Tayra\tayra-service.exe`, true
	if c, err := p.Accept(tool); err != nil || !c.Tool {
		t.Fatalf("tool: %+v, %v", c, err)
	}
	ui.SessionUser = "S-1-5-21-1-2-3-1002"
	if c, err := p.Accept(ui); err == nil || c != (Caller{}) {
		t.Fatalf("rejected client: %+v, %v", c, err)
	}
}
