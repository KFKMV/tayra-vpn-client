//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ImpersonateNamedPipeClient нет в golang.org/x/sys/windows — вызов advapi32 напрямую.
var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// clientIdentity — кто на другом конце канала h (ClientIdentity). Зовётся после чтения заголовка первого кадра (тело
// ещё не прочитано): до любого чтения ImpersonateNamedPipeClient отказывает. Ошибка — сведения о клиенте не собрать (клиент тогда не принят).
func clientIdentity(h windows.Handle) (ClientIdentity, error) {
	var id ClientIdentity
	if err := windows.GetNamedPipeClientProcessId(h, &id.PID); err != nil {
		return id, fmt.Errorf("client process id: %w", err)
	}
	img, err := processImage(id.PID)
	if err != nil {
		return id, err
	}
	id.Image = img
	if err := windows.ProcessIdToSessionId(id.PID, &id.ProcessSession); err != nil {
		return id, fmt.Errorf("client process session: %w", err)
	}
	tok, err := clientToken(h)
	if errors.Is(err, windows.ERROR_CANT_OPEN_ANONYMOUS) {
		// Клиент открыл канал с SECURITY_ANONYMOUS: токена нет, узнать пользователя нельзя — отказ по уровню.
		id.Level = LevelAnonymous
		return id, nil
	}
	if err != nil {
		return id, err
	}
	defer tok.Close() //nolint:errcheck // токен только читался; ошибка закрытия дескриптора ничего не меняет
	u, err := tok.GetTokenUser()
	if err != nil {
		return id, fmt.Errorf("client token user: %w", err)
	}
	id.TokenUser = u.User.Sid.String()
	if id.TokenSession, err = tokenUint32(tok, windows.TokenSessionId); err != nil {
		return id, fmt.Errorf("client token session: %w", err)
	}
	lvl, err := tokenUint32(tok, windows.TokenImpersonationLevel)
	if err != nil {
		return id, fmt.Errorf("client token impersonation level: %w", err)
	}
	id.Level = levelName(lvl)
	id.Elevated = tok.IsElevated()
	id.SessionUser, id.SessionUserErr = sessionUser(id.ProcessSession)
	return id, nil
}

// clientToken — токен клиента канала: ImpersonateNamedPipeClient → OpenThreadToken (от имени службы, openAsSelf) →
// RevertToSelf. Всё — на отдельном закреплённом потоке: если RevertToSelf откажет, поток с чужим токеном не вернётся
// в планировщик Go (горутина выходит без UnlockOSThread, и Go завершает этот поток).
func clientToken(h windows.Handle) (windows.Token, error) {
	type result struct {
		t   windows.Token
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		var res result
		reverted := true
		defer func() {
			if reverted {
				runtime.UnlockOSThread()
			}
			ch <- res
		}()
		if r, _, e := procImpersonateNamedPipeClient.Call(uintptr(h)); r == 0 {
			res.err = fmt.Errorf("impersonate pipe client: %w", e)
			// Олицетворение не началось — возвращать нечего, но RevertToSelf безопасен и снимает сомнения.
			if err := windows.RevertToSelf(); err != nil {
				reverted = false
				res.err = errors.Join(res.err, fmt.Errorf("revert to self: %w", err))
			}
			return
		}
		thread, err := windows.GetCurrentThread()
		if err == nil {
			err = windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &res.t)
		}
		if err != nil {
			res.err = fmt.Errorf("open client token: %w", err)
		}
		if rerr := windows.RevertToSelf(); rerr != nil {
			reverted = false
			res.err = errors.Join(res.err, fmt.Errorf("revert to self: %w", rerr))
		}
	}()
	r := <-ch
	if r.err != nil && r.t != 0 {
		r.err = errors.Join(r.err, r.t.Close())
		r.t = 0
	}
	return r.t, r.err
}

// processImage — полный путь образа процесса pid (QueryFullProcessImageName, путь Win32).
func processImage(pid uint32) (string, error) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("open client process: %w", err)
	}
	defer windows.CloseHandle(p) //nolint:errcheck // дескриптор только читался; ошибка закрытия ничего не меняет
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(p, 0, &buf[0], &n); err != nil {
		return "", fmt.Errorf("client process image: %w", err)
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// sessionUser — SID пользователя сессии (WTSQueryUserToken; нужен SeTcbPrivilege — он есть у LocalSystem, у режима
// --console и тестов обычно нет: тогда ошибка, и клиент не принимается).
func sessionUser(session uint32) (string, error) {
	var t windows.Token
	if err := windows.WTSQueryUserToken(session, &t); err != nil {
		return "", fmt.Errorf("session %d user token: %w", session, err)
	}
	defer t.Close() //nolint:errcheck // токен только читался; ошибка закрытия дескриптора ничего не меняет
	u, err := t.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("session %d user: %w", session, err)
	}
	return u.User.Sid.String(), nil
}

func tokenUint32(t windows.Token, class uint32) (uint32, error) {
	var v, n uint32
	if err := windows.GetTokenInformation(t, class, (*byte)(unsafe.Pointer(&v)), uint32(unsafe.Sizeof(v)), &n); err != nil {
		return 0, err
	}
	return v, nil
}

func levelName(l uint32) string {
	switch l {
	case windows.SecurityAnonymous:
		return LevelAnonymous
	case windows.SecurityIdentification:
		return LevelIdentification
	case windows.SecurityImpersonation:
		return LevelImpersonation
	case windows.SecurityDelegation:
		return LevelDelegation
	}
	return fmt.Sprintf("unknown(%d)", l)
}
