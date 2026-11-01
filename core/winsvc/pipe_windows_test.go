//go:build windows

package winsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"github.com/kfkmv/android-vpn-client/core/service"
)

var pipeSeq atomic.Int64

// testPipes — каналы со своими именами (не мешают установленной службе) и проверкой клиента verify.
func testPipes(t *testing.T, verify func(ClientIdentity) error) (PipeNames, *memLog) {
	t.Helper()
	l := &memLog{}
	srv, err := NewServer(ServerOptions{Log: l, Build: "test", HelloTimeout: 5 * time.Second, Access: NewOwner(&service.MemStore{}, l)})
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf(`\\.\pipe\TayraVpnTest-%d-%d`, os.Getpid(), pipeSeq.Add(1))
	names := PipeNames{Cmd: base + `\cmd`, Events: base + `\events`}
	p, err := ListenPipes(srv, names, l, func(id ClientIdentity) (Caller, error) {
		return Caller{User: id.TokenUser, Session: id.ProcessSession}, verify(id)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("close pipes: %v", err)
		}
	})
	return names, l
}

// dial — клиент как интерфейс (PipeVpnBridge): GENERIC_READ | FILE_WRITE_DATA (без FILE_CREATE_PIPE_INSTANCE) и
// уровень «идентификация» (SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION), синхронный дескриптор.
func dial(t *testing.T, name string, flags uint32) *os.File {
	t.Helper()
	p16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	// ERROR_PIPE_BUSY — свободного экземпляра пока нет (namedpipe держит первый экземпляр занятым, новый создаёт Accept):
	// клиент повторяет, как PipeVpnBridge (WaitNamedPipe), до 5 с.
	deadline := time.Now().Add(5 * time.Second)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(p16, windows.GENERIC_READ|windows.FILE_WRITE_DATA, 0, nil, windows.OPEN_EXISTING, flags, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	f := os.NewFile(uintptr(h), name)
	t.Cleanup(func() { f.Close() }) // конец теста: сервер мог уже закрыть канал
	return f
}

const identification = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION

func roundTrip(t *testing.T, f *os.File, id uint64, method string, params any) Response {
	t.Helper()
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(f, b); err != nil {
		t.Fatal(err)
	}
	body, err := ReadFrame(f)
	if err != nil {
		t.Fatalf("%s: read: %v", method, err)
	}
	var r Response
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestPipeHelloStatus — настоящий именованный канал: hello и status; служба узнаёт клиента — этот процесс, его
// образ, его пользователя, уровень «идентификация», сессию процесса и токена (пользователь сессии через
// WTSQueryUserToken тесту без SeTcbPrivilege обычно недоступен — это пишется в вывод теста, а не прячется).
func TestPipeHelloStatus(t *testing.T) {
	var mu sync.Mutex
	var got ClientIdentity
	names, _ := testPipes(t, func(id ClientIdentity) error {
		mu.Lock()
		got = id
		mu.Unlock()
		return nil
	})
	f := dial(t, names.Cmd, identification)
	if r := roundTrip(t, f, 1, MethodHello, HelloParams{Protocol: ProtocolVersion, Build: "test"}); r.Error != nil {
		t.Fatalf("hello: %+v", r.Error)
	}
	r := roundTrip(t, f, 2, MethodStatus, nil)
	if r.Error != nil || !strings.Contains(string(r.Result), `"state":"disconnected"`) {
		t.Fatalf("status: %s %+v", r.Result, r.Error)
	}
	mu.Lock()
	id := got
	mu.Unlock()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		t.Fatal(err)
	}
	if id.PID != uint32(os.Getpid()) || !samePath(id.Image, exe) || id.Level != LevelIdentification ||
		id.TokenUser != u.User.Sid.String() || id.ProcessSession != session || id.TokenSession != session {
		t.Fatalf("identity %+v; want pid %d, image %s, user %s, session %d", id, os.Getpid(), exe, u.User.Sid, session)
	}
	t.Logf("client session %d; session user: %q (error: %v)", id.ProcessSession, id.SessionUser, id.SessionUserErr)
}

// TestToolPipe — канал команды администратора (openToolPipe, tayra-service.exe set-device/connect/status): уровень
// «идентификация», как у интерфейса, и срок ожидания ставится (асинхронный дескриптор; у синхронного SetDeadline —
// «file type does not support deadline»), hello и status проходят, просроченный срок обрывает чтение.
func TestToolPipe(t *testing.T) {
	var mu sync.Mutex
	var got ClientIdentity
	names, _ := testPipes(t, func(id ClientIdentity) error {
		mu.Lock()
		got = id
		mu.Unlock()
		return nil
	})
	f, h, err := openToolPipe(names.Cmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() }) // конец теста: сервер мог уже закрыть канал
	var server uint32
	if err := windows.GetNamedPipeServerProcessId(h, &server); err != nil || server != uint32(os.Getpid()) {
		t.Fatalf("pipe server pid %d, %v; want %d", server, err, os.Getpid())
	}
	if err := f.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := toolRound(f, 1, MethodHello, HelloParams{Protocol: ProtocolVersion, Build: "test"}); err != nil {
		t.Fatalf("hello: %v", err)
	}
	if _, err := toolRound(f, 2, MethodStatus, nil); err != nil {
		t.Fatalf("status: %v", err)
	}
	mu.Lock()
	level := got.Level
	mu.Unlock()
	if level != LevelIdentification {
		t.Fatalf("level %v, want identification", level)
	}
	// Срок истёк — чтение без ответа сервера обрывается ошибкой, а не висит.
	if err := f.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(f); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read past the deadline: %v, want os.ErrDeadlineExceeded", err)
	}
}

// TestPipeAnonymousClientRejected — клиент с SECURITY_ANONYMOUS (так открывает канал namedpipe.Dial): служба не может
// узнать пользователя — ipc_client_rejected.
func TestPipeAnonymousClientRejected(t *testing.T) {
	names, l := testPipes(t, func(id ClientIdentity) error {
		if id.Level != LevelIdentification {
			return fmt.Errorf("client impersonation level %s", id.Level)
		}
		return nil
	})
	c, err := namedpipe.DialTimeout(names.Cmd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() // конец теста
	b, err := json.Marshal(map[string]any{"id": 1, "method": MethodHello, "params": HelloParams{Protocol: ProtocolVersion}})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(c, b); err != nil {
		t.Fatal(err)
	}
	body, err := ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if r.Error == nil || r.Error.Code != CodeClientRejected {
		t.Fatalf("response %+v", r)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(l.text(), "client rejected") {
		if time.Now().After(deadline) {
			t.Fatalf("no rejection in the log: %s", l.text())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(l.text(), "level anonymous") {
		t.Errorf("rejection reason: %s", l.text())
	}
}

// TestPipeFirstInstance — канал с тем же именем второй раз не создаётся (FILE_CREATE = FILE_FLAG_FIRST_PIPE_INSTANCE):
// чужой процесс не подменит канал службы.
func TestPipeFirstInstance(t *testing.T) {
	names, l := testPipes(t, func(ClientIdentity) error { return nil })
	srv, err := NewServer(ServerOptions{Log: l, Build: "test", HelloTimeout: time.Second, Access: NewOwner(&service.MemStore{}, l)})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ListenPipes(srv, names, l, func(ClientIdentity) (Caller, error) { return Caller{}, nil })
	if err == nil {
		p.Close() // тест уже падает
		t.Fatal("second listener on the same pipe name was created")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_PIPE_BUSY) &&
		!errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		t.Logf("second listener refused with %v", err)
	}
}

// TestPipeACL — у канала DACL PipeSDDL: запрет Network, полный доступ SYSTEM и администраторам, чтение и запись без
// FILE_CREATE_PIPE_INSTANCE — Interactive Users.
func TestPipeACL(t *testing.T) {
	names, _ := testPipes(t, func(ClientIdentity) error { return nil })
	f := dial(t, names.Cmd, identification)
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := aceList(t, sd), aceList(t, sddl(t, PipeSDDL)); !slices.Equal(got, want) {
		t.Fatalf("pipe dacl %v, want %v", got, want)
	}
	for _, a := range aceList(t, sd) {
		if strings.HasSuffix(a, " "+iuSID) && strings.Contains(a, "mask 0x12019b") {
			return
		}
	}
	t.Fatalf("no interactive users entry without FILE_CREATE_PIPE_INSTANCE: %v", aceList(t, sd))
}

// iuSID — Interactive Users (IU).
const iuSID = "S-1-5-4"

func sddl(t *testing.T, s string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

// aceList — записи DACL строками «тип флаги маска SID» (флаг наследования INHERITED_ACE отброшен: его проверяют
// отдельно).
func aceList(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) []string {
	t.Helper()
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		out = append(out, fmt.Sprintf("type %d flags 0x%x mask 0x%x %s", ace.Header.AceType,
			ace.Header.AceFlags&^windows.INHERITED_ACE, ace.Mask, sid))
	}
	return out
}

// allInherited — каждая запись DACL унаследована (INHERITED_ACE), своих нет.
func allInherited(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) bool {
	t.Helper()
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE == 0 {
			return false
		}
	}
	return acl.AceCount > 0
}

// TestServerPID — клиент узнаёт PID процесса сервера канала (GetNamedPipeServerProcessId): так интерфейс сверяет его с
// PID службы TayraVpn из SCM (vpn_service_spoofed).
func TestServerPID(t *testing.T) {
	names, _ := testPipes(t, func(ClientIdentity) error { return nil })
	f := dial(t, names.Cmd, identification)
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		t.Fatal(err)
	}
	if pid != uint32(os.Getpid()) {
		t.Fatalf("server pid %d, want %d", pid, os.Getpid())
	}
}

// TestPipeEvents — канал events: hello и сразу событие status.
func TestPipeEvents(t *testing.T) {
	names, _ := testPipes(t, func(ClientIdentity) error { return nil })
	f := dial(t, names.Events, identification)
	if r := roundTrip(t, f, 1, MethodHello, HelloParams{Protocol: ProtocolVersion}); r.Error != nil {
		t.Fatalf("hello: %+v", r.Error)
	}
	body, err := ReadFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	var e Event
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatal(err)
	}
	if e.Event != EventStatus {
		t.Fatalf("event %+v", e)
	}
}
