package winsvc

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Уровни олицетворения токена клиента канала (SECURITY_IMPERSONATION_LEVEL).
const (
	LevelAnonymous      = "anonymous"
	LevelIdentification = "identification"
	LevelImpersonation  = "impersonation"
	LevelDelegation     = "delegation"
)

// ClientIdentity — кто подключился к каналу (Windows: identity_windows.go). Собирается после заголовка первого кадра:
// GetNamedPipeClientProcessId → процесс (путь образа, сессия ProcessIdToSessionId); ImpersonateNamedPipeClient →
// OpenThreadToken → RevertToSelf → пользователь, сессия и уровень олицетворения токена; WTSQueryUserToken → пользователь
// этой сессии.
type ClientIdentity struct {
	PID   uint32
	Image string
	// ProcessSession — сессия процесса клиента (ProcessIdToSessionId).
	ProcessSession uint32
	// TokenSession — сессия токена клиента (TokenSessionId).
	TokenSession uint32
	// TokenUser — SID пользователя токена клиента.
	TokenUser string
	// Level — уровень олицетворения, который дал клиент (SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION).
	Level string
	// SessionUser — SID пользователя сессии (WTSQueryUserToken); "" и SessionUserErr — не узнать.
	SessionUser    string
	SessionUserErr error
	// Elevated — токен клиента повышен (TokenElevation: «запуск от имени администратора»).
	Elevated bool
}

// ClientPolicy — кого служба принимает в канал: интерфейс Tayra.exe из папки службы и свою команду администратора —
// tayra-service.exe из той же папки, запущенную с повышением (диагностика: status, connect, disconnect, set-device,
// clear-device, wg-key; docs/08, «Команды администратора»). Обоих — только из интерактивной сессии, от её пользователя, с
// уровнем «идентификация». Кто из принятых может управлять VPN — Owner (владелец устройства).
type ClientPolicy struct {
	// Image — полный путь Tayra.exe в папке службы (Config.ClientImage).
	Image string
	// Tool — полный путь tayra-service.exe (os.Executable службы); "" — команда администратора не принимается.
	Tool string
	// Publisher — проверка издателя образа интерфейса (Signing.ClientCheck: WinVerifyTrust и тот же издатель, что у
	// службы) в подписанной сборке; nil — неподписанная сборка, издатель не проверяется (строка журнала при запуске).
	// Команда администратора — тот же файл, что служба: её подпись проверена при запуске службы.
	Publisher func(image string) error
}

// Check — клиент принят (nil) или причина отказа для журнала службы. В причине нет SID и полного пути клиента: только
// имя файла, номера сессий и уровень — этого хватает поддержке, а лишнего о пользователе журнал не хранит.
//
// Издатель Tayra.exe проверяется только в подписанной сборке (Publisher, signing.go) — последним шагом, после
// дешёвых проверок. В неподписанной путь образа защищает ACL Program Files: обычный пользователь подменить Tayra.exe
// там не может.
func (p ClientPolicy) Check(id ClientIdentity) error {
	if p.Image == "" {
		return errors.New("client policy has no image path")
	}
	tool := p.Tool != "" && samePath(id.Image, p.Tool)
	if !samePath(id.Image, p.Image) && !tool {
		return fmt.Errorf("client image %q is not %s", baseName(id.Image), p.Image)
	}
	if tool && !id.Elevated {
		return errors.New("admin tool client is not elevated (run it as administrator)")
	}
	if id.ProcessSession == 0 {
		return errors.New("client process is in session 0, not an interactive session")
	}
	if id.Level != LevelIdentification {
		return fmt.Errorf("client impersonation level %s, want %s", id.Level, LevelIdentification)
	}
	if id.TokenSession != id.ProcessSession {
		return fmt.Errorf("client token session %d differs from its process session %d", id.TokenSession, id.ProcessSession)
	}
	if id.SessionUserErr != nil || id.SessionUser == "" {
		return fmt.Errorf("user of session %d is unknown: %v", id.ProcessSession, id.SessionUserErr)
	}
	if !strings.EqualFold(id.TokenUser, id.SessionUser) {
		return fmt.Errorf("client user is not the user of session %d", id.ProcessSession)
	}
	if p.Publisher != nil && !tool {
		if err := p.Publisher(id.Image); err != nil {
			return fmt.Errorf("client image %q: %w", baseName(id.Image), err)
		}
	}
	return nil
}

// Caller — кто вызывает метод канала (после проверки клиента, ClientPolicy.Accept): пользователь токена (SID — только
// для сверки с владельцем устройства, в журнал не пишется), его сессия и команда ли это администратора.
type Caller struct {
	// User — SID пользователя токена клиента.
	User string
	// Session — интерактивная сессия клиента (номер — для журнала).
	Session uint32
	// Tool — команда администратора (tayra-service.exe этой папки с повышением), а не интерфейс.
	Tool bool
}

// Accept — клиент принят ([ClientPolicy.Check]) и кто он для методов канала.
func (p ClientPolicy) Accept(id ClientIdentity) (Caller, error) {
	if err := p.Check(id); err != nil {
		return Caller{}, err
	}
	return Caller{User: id.TokenUser, Session: id.ProcessSession, Tool: p.Tool != "" && samePath(id.Image, p.Tool)}, nil
}

// samePath — пути Windows равны без учёта регистра и вида разделителей (пути образов NTFS регистр не различают).
func samePath(a, b string) bool {
	norm := func(s string) string { return strings.ReplaceAll(s, "/", `\`) }
	return a != "" && strings.EqualFold(norm(a), norm(b))
}

// baseName — имя файла пути Windows на любой ОС (тесты на Linux).
func baseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	return filepath.Base(p)
}
