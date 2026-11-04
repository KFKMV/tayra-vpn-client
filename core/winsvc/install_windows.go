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

// Install — зарегистрировать службу TayraVpn для exe (установщик — app/windows/installer/tayra.iss, команда
// install; разработка и CI): LocalSystem, автозапуск, SERVICE_SID_TYPE_UNRESTRICTED (свой SID NT SERVICE\TayraVpn — им
// выдан доступ к папке данных), RequiredPrivileges, зависимости, восстановление RecoveryDelays; затем источник журнала
// событий EventSource. Путь — только внутри Program Files (туда обычный пользователь не пишет), в SCM — в кавычках
// (mgr.CreateService берёт путь с пробелами в кавычки).
//
// Служба уже есть (установка поверх, обновление) — её настройки пишутся заново теми же значениями (UpdateConfig и
// configure), служба не удаляется: её данные, устройство и владелец в ProgramData\Tayra остаются. Ответ — создана ли
// служба. Сбой после создания новой службы — она удаляется, ошибка — обе причины.
func Install(exe string) (created bool, err error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return false, fmt.Errorf("Program Files folder: %w", err)
	}
	if !underDir(exe, pf) {
		return false, fmt.Errorf("service executable %s is not inside %s: refused (a user could replace it)", exe, pf)
	}
	if created, err = install(exe); err != nil {
		return created, err
	}
	if err := RegisterEventSource(); err != nil {
		return created, fmt.Errorf("service %s installed, the event log source is not: %w", ServiceName, err)
	}
	return created, nil
}

// serviceConfig — настройки службы в SCM для exe (те же при создании и при установке поверх).
func serviceConfig(exe string) mgr.Config {
	return mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		DisplayName:      ServiceDisplayName,
		Description:      ServiceDescription,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		Dependencies:     ServiceDependencies,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		BinaryPathName:   `"` + exe + `"`,
		ServiceStartName: "LocalSystem",
	}
}

func install(exe string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // соединение с SCM только закрывается; ошибка закрытия ничего не меняет
	if s, err := m.OpenService(ServiceName); err == nil {
		defer s.Close() //nolint:errcheck // дескриптор службы только закрывается; ошибка закрытия ничего не меняет
		if err := s.UpdateConfig(serviceConfig(exe)); err != nil {
			return false, fmt.Errorf("update service %s: %w", ServiceName, err)
		}
		return false, configure(s)
	}
	cfg := serviceConfig(exe)
	cfg.BinaryPathName, cfg.ServiceStartName = "", ""
	s, err := m.CreateService(ServiceName, exe, cfg)
	if err != nil {
		return false, fmt.Errorf("create service %s: %w", ServiceName, err)
	}
	defer s.Close() //nolint:errcheck // дескриптор службы только закрывается; ошибка закрытия ничего не меняет
	if err := configure(s); err != nil {
		return true, errors.Join(err, s.Delete())
	}
	return true, nil
}

// Start — запустить службу TayraVpn и дождаться Running (до StopTimeout); уже работает — ничего (установщик).
func Start() error {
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
	if st.State != svc.Running {
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("start service %s: %w", ServiceName, err)
		}
	}
	return waitState(s, svc.Running)
}

// Stop — остановить службу TayraVpn и дождаться Stopped (до StopTimeout); её нет или она остановлена — ничего
// (установщик перед заменой файлов). VPN не отключается: kill switch держит, пока службы нет (docs/08, «Kill switch»).
func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // см. install
	s, err := m.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	}
	defer s.Close() //nolint:errcheck // см. install
	return stopService(s)
}

// StopTimeout — сколько ждать остановки или запуска службы (Stop, Start, Uninstall): служба снимает туннель и закрывает
// каналы за секунды; дольше — ошибка с состоянием.
const StopTimeout = 30 * time.Second

func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("query service %s: %w", ServiceName, err)
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop service %s: %w", ServiceName, err)
		}
	}
	return waitState(s, svc.Stopped)
}

func waitState(s *mgr.Service, want svc.State) error {
	begin := time.Now()
	deadline := begin.Add(StopTimeout)
	for {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service %s: %w", ServiceName, err)
		}
		if st.State == want {
			return nil
		}
		// Запуск: служба снова «остановлена» через 2 с после команды — она не стартовала (папка данных, каналы), ждать
		// дальше нечего; причина — в коде выхода и журналах.
		if want == svc.Running && st.State == svc.Stopped && time.Since(begin) > 2*time.Second {
			return fmt.Errorf("service %s stopped instead of starting (exit code %d, service code %d): see the event log and "+
				"service.log", ServiceName, st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service %s did not reach state %d in %s (state %d)", ServiceName, want, StopTimeout, st.State)
		}
		time.Sleep(300 * time.Millisecond)
	}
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

// Uninstall — остановить (до StopTimeout) и удалить службу TayraVpn, снять её kill switch (WFP: без службы его некому
// снять, и интернет остался бы закрытым до перезагрузки) и удалить источник журнала событий. Службы уже нет — kill
// switch и источник всё равно снимаются (повтор удаления после сбоя). Папку данных не трогает — remove-data
// (RemoveServiceData), её вызывает программа удаления по выбору пользователя.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // см. install
	s, err := m.OpenService(ServiceName)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
	case err != nil:
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	default:
		defer s.Close() //nolint:errcheck // см. install
		if err := stopService(s); err != nil {
			return err
		}
		if err := s.Delete(); err != nil {
			return fmt.Errorf("delete service %s: %w", ServiceName, err)
		}
	}
	if err := RemoveKillSwitch(); err != nil {
		return fmt.Errorf("service %s deleted, but its kill switch is not removed (wfp): %w", ServiceName, err)
	}
	if _, err := RemoveEventSource(); err != nil {
		return fmt.Errorf("service %s deleted and its kill switch removed, the event log source is not: %w", ServiceName, err)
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
