//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Install — зарегистрировать службу TayraVpn для exe (разработка и проверка в CI; у пользователей это делает
// установщик, W4): LocalSystem, автозапуск, SERVICE_SID_TYPE_UNRESTRICTED (свой SID NT SERVICE\TayraVpn — им выдан
// доступ к папке данных), RequiredPrivileges, восстановление RecoveryDelays. Путь — только внутри Program Files (туда
// обычный пользователь не пишет), в SCM — в кавычках (mgr.CreateService берёт путь с пробелами в кавычки). Сбой
// после создания — служба удаляется, ошибка — обе причины.
func Install(exe string) error {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return fmt.Errorf("Program Files folder: %w", err)
	}
	if !underDir(exe, pf) {
		return fmt.Errorf("service executable %s is not inside %s: refused (a user could replace it)", exe, pf)
	}
	return install(exe)
}

func install(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // соединение с SCM только закрывается; ошибка закрытия ничего не меняет
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		DisplayName:  ServiceDisplayName,
		Description:  ServiceDescription,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		Dependencies: ServiceDependencies,
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	})
	if err != nil {
		return fmt.Errorf("create service %s: %w", ServiceName, err)
	}
	defer s.Close() //nolint:errcheck // дескриптор службы только закрывается; ошибка закрытия ничего не меняет
	if err := configure(s); err != nil {
		return errors.Join(err, s.Delete())
	}
	return nil
}

func configure(s *mgr.Service) error {
	actions := make([]mgr.RecoveryAction, len(RecoveryDelays))
	for i, d := range RecoveryDelays {
		actions[i] = mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d}
	}
	if err := s.SetRecoveryActions(actions, RecoveryResetSeconds); err != nil {
		return fmt.Errorf("recovery actions: %w", err)
	}
	// Выход с ненулевым кодом (не стартовала: папка данных, каналы) — тоже сбой для восстановления, а не тихая остановка.
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("recovery on non-crash failures: %w", err)
	}
	if err := setRequiredPrivileges(s.Handle, RequiredPrivileges); err != nil {
		return err
	}
	return nil
}

// serviceRequiredPrivilegesInfo — SERVICE_REQUIRED_PRIVILEGES_INFO (winsvc.h): список MULTI_SZ.
type serviceRequiredPrivilegesInfo struct {
	RequiredPrivileges *uint16
}

func setRequiredPrivileges(h windows.Handle, privs []string) error {
	ms, err := multiSZ(privs)
	if err != nil {
		return err
	}
	info := serviceRequiredPrivilegesInfo{RequiredPrivileges: &ms[0]}
	if err := windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info))); err != nil {
		return fmt.Errorf("required privileges: %w", err)
	}
	return nil
}

// requiredPrivileges — список SERVICE_REQUIRED_PRIVILEGES_INFO службы из SCM.
func requiredPrivileges(h windows.Handle) ([]string, error) {
	var need uint32
	err := windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, nil, 0, &need)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, fmt.Errorf("query required privileges size: %w", err)
	}
	buf := make([]byte, need)
	if err := windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &buf[0], need, &need); err != nil {
		return nil, fmt.Errorf("query required privileges: %w", err)
	}
	info := (*serviceRequiredPrivilegesInfo)(unsafe.Pointer(&buf[0]))
	var out []string
	for p := info.RequiredPrivileges; p != nil && *p != 0; {
		s := windows.UTF16PtrToString(p)
		out = append(out, s)
		// Следующая строка MULTI_SZ — после этой и её нуля (длина в единицах UTF-16; буфер buf жив до выхода).
		p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2*(len(utf16.Encode([]rune(s)))+1)))
	}
	return out, nil
}

func multiSZ(ss []string) ([]uint16, error) {
	var out []uint16
	for _, s := range ss {
		u, err := windows.UTF16FromString(s)
		if err != nil {
			return nil, fmt.Errorf("privilege %q: %w", s, err)
		}
		out = append(out, u...)
	}
	return append(out, 0), nil
}

// Uninstall — остановить (до 20 с) и удалить службу TayraVpn, затем снять её kill switch. Папку данных не трогает: её
// убирает установщик (W4).
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // см. install
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	}
	defer s.Close() //nolint:errcheck // см. install
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("query service %s: %w", ServiceName, err)
	}
	if st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop service %s: %w", ServiceName, err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for st.State != svc.Stopped {
			if time.Now().After(deadline) {
				return fmt.Errorf("service %s did not stop in 20 s (state %d)", ServiceName, st.State)
			}
			time.Sleep(300 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				return fmt.Errorf("query service %s: %w", ServiceName, err)
			}
		}
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service %s: %w", ServiceName, err)
	}
	// Kill switch службы (WFP, сессия нединамическая) — снимается явно: без службы его некому снять, и интернет остался
	// бы закрытым до перезагрузки.
	if err := RemoveKillSwitch(); err != nil {
		return fmt.Errorf("service %s deleted, but its kill switch is not removed (wfp): %w", ServiceName, err)
	}
	return nil
}

// underDir — путь p внутри dir (без учёта регистра, после очистки; «..» не выводит наружу).
func underDir(p, dir string) bool {
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false
	}
	return rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) &&
		strings.EqualFold(filepath.Join(dir, rel), p)
}
