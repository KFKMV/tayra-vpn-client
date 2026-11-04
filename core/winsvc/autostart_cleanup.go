package winsvc

import (
	"errors"
	"fmt"
	"strings"
)

// Записи «Запускать Tayra при входе в Windows» всех пользователей при удалении программы (вопрос W3, решение W4;
// docs/08-windows-architecture.md, «Удаление»). Запись — значение AutostartValue в HKCU\…\Run пользователя (её пишет
// Tayra.exe этого пользователя, app/windows/runner/windows_shell.cpp) и, если пользователь выключал её в «Диспетчере
// задач», значение с тем же именем в …\Explorer\StartupApproved\Run.
//
// Кто убирает: команда tayra-service.exe remove-autostart, её запускает программа удаления (Inno Setup, с правами
// администратора), а не служба. Чтобы дойти до профилей, в которые сейчас никто не вошёл, раздел NTUSER.DAT
// подгружается (RegLoadKey) — для этого нужны SeBackupPrivilege и SeRestorePrivilege. У администратора с повышением
// они есть (выключены, команда включает их у своего процесса); службе их не даём: SeBackupPrivilege читает любой файл
// компьютера, а службе для VPN он не нужен (RequiredPrivileges, install.go).
//
// Что удаляется: только значение, которое указывает на Tayra.exe этой установки ("<папка>\Tayra.exe" в начале команды,
// без учёта регистра). Значение с тем же именем, но на другой файл (другая копия Tayra), остаётся — строкой вывода.
// Профиль не открылся (файл занят, повреждён, профиль на сети) — строка вывода и следующий профиль: удаление программы
// из-за одного профиля не останавливается; запись в нём указывает на удалённый файл, и Windows её пропускает.

// AutostartValue — имя значения автозапуска интерфейса (то же — autostartEntryName в app/lib/src/platform/windows/autostart.dart).
const AutostartValue = "Tayra VPN"

// Разделы автозапуска в профиле пользователя (от корня его HKCU).
const (
	RunKey             = `Software\Microsoft\Windows\CurrentVersion\Run`
	StartupApprovedKey = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
)

// UserProfile — профиль пользователя Windows из ProfileList: SID и папка профиля (там NTUSER.DAT).
type UserProfile struct {
	SID  string
	Path string
}

// UserHive — раздел HKCU одного пользователя (загруженный HKU\<SID> или подгруженный NTUSER.DAT).
type UserHive interface {
	// ReadString — строковое значение name раздела path; нет значения или раздела — ok=false.
	ReadString(path, name string) (value string, ok bool, err error)
	// DeleteValue — удалить значение; его не было — false.
	DeleteValue(path, name string) (bool, error)
}

// UserHives — профили компьютера и доступ к их разделам (autostart_windows.go; в тестах — подделка).
type UserHives interface {
	Profiles() ([]UserProfile, error)
	// Open — раздел пользователя p: загруженный (пользователь вошёл) или подгруженный из NTUSER.DAT; close — отпустить
	// (выгрузить подгруженный). loaded — раздел уже был загружен.
	Open(p UserProfile) (h UserHive, loaded bool, close func() error, err error)
}

// IsUserSID — SID обычного пользователя (S-1-5-21-…): системные учётные записи (S-1-5-18, -19, -20) Tayra не запускают.
func IsUserSID(sid string) bool { return strings.HasPrefix(sid, "S-1-5-21-") }

// isOurAutostart — команда запускает appExe (путь в кавычках или без, без учёта регистра).
func isOurAutostart(cmd, appExe string) bool {
	c := strings.TrimSpace(cmd)
	if strings.HasPrefix(c, `"`) {
		end := strings.Index(c[1:], `"`)
		if end < 0 {
			return false
		}
		return samePath(c[1:1+end], appExe)
	}
	first, _, _ := strings.Cut(c, " ")
	return samePath(first, appExe)
}

// RemoveAutostartAllUsers — убрать запись автозапуска Tayra.exe appExe у всех пользователей; out — строки вывода
// (по профилю: что сделано или почему нет; SID в выводе — администратор компьютера и так видит профили). Ошибка — только
// если список профилей не читается; сбои отдельных профилей — в out и в счёте failed.
func RemoveAutostartAllUsers(h UserHives, appExe string, out func(string)) (removed, failed int, err error) {
	profiles, err := h.Profiles()
	if err != nil {
		return 0, 0, fmt.Errorf("user profiles: %w", err)
	}
	for _, p := range profiles {
		if !IsUserSID(p.SID) {
			continue
		}
		n, perr := removeAutostart(h, p, appExe, out)
		removed += n
		if perr != nil {
			failed++
			out(fmt.Sprintf("autostart: profile %s: %v (the entry, if any, points to a removed file and Windows skips it)", p.SID, perr))
		}
	}
	out(fmt.Sprintf("autostart: %d entr(ies) of Tayra removed, %d profile(s) not opened", removed, failed))
	return removed, failed, nil
}

func removeAutostart(h UserHives, p UserProfile, appExe string, out func(string)) (n int, err error) {
	hive, loaded, closeHive, err := h.Open(p)
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := closeHive(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("unload the profile: %w", cerr))
		}
	}()
	how := "loaded from NTUSER.DAT"
	if loaded {
		how = "signed in"
	}
	cmd, ok, err := hive.ReadString(RunKey, AutostartValue)
	if err != nil {
		return 0, fmt.Errorf("read the run entry: %w", err)
	}
	if ok && !isOurAutostart(cmd, appExe) {
		out(fmt.Sprintf("autostart: profile %s (%s): %q points to another file, kept", p.SID, how, AutostartValue))
		return 0, nil
	}
	if ok {
		if _, err := hive.DeleteValue(RunKey, AutostartValue); err != nil {
			return 0, fmt.Errorf("delete the run entry: %w", err)
		}
		n++
	}
	// Отметка «выключено в Диспетчере задач» без записи Run ничего не значит — убирается вместе с ней.
	if del, err := hive.DeleteValue(StartupApprovedKey, AutostartValue); err != nil {
		return n, fmt.Errorf("delete the task manager mark: %w", err)
	} else if del {
		out(fmt.Sprintf("autostart: profile %s (%s): the task manager mark removed", p.SID, how))
	}
	if n > 0 {
		out(fmt.Sprintf("autostart: profile %s (%s): the entry removed", p.SID, how))
	}
	return n, nil
}
