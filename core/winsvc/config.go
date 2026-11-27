package winsvc

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/kfkmv/android-vpn-client/core/releaselist"
)

// Build — сборка службы, ставится при сборке: -ldflags "-X github.com/kfkmv/android-vpn-client/core/winsvc.Build=<версия>"
// (workflow windows.yml берёт версию из app/pubspec.yaml). Без метки — "dev": так видно в журнале и в ответе hello, что
// служба собрана не CI.
var Build = "dev"

// ReleaseListPubKeys — открытые ключи подписанного списка версий (RELEASE_LIST_PUBKEYS: base64 32 байт через запятую;
// -ldflags -X …/winsvc.ReleaseListPubKeys=…, windows.yml). Пусто — обновления в этой сборке выключены (строка журнала,
// UpdateState.phase off), значения по умолчанию нет.
var ReleaseListPubKeys = ""

// ReleaseMirrorURL — резервное хранилище обновлений (RELEASE_MIRROR_URL): копия dl.tayravpn.com по тем же путям
// (<адрес>/windows/versions.json). Пусто — только dl.tayravpn.com (строка журнала); адрес в журнал не пишется.
var ReleaseMirrorURL = ""

// ParseReleaseListKeys — ключи из ReleaseListPubKeys (releaselist.ParsePublicKeys).
func ParseReleaseListKeys(csv string) ([]ed25519.PublicKey, error) {
	return releaselist.ParsePublicKeys(csv)
}

// ParseReleaseMirror — адрес резервного хранилища: https без запроса и фрагмента, путь с «/» на конце; пусто — nil.
// Текст ошибки — без адреса (резервный адрес не публикуется).
func ParseReleaseMirror(s string) (*url.URL, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("RELEASE_MIRROR_URL must be an https address without a query, a fragment or a user")
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u, nil
}

// ServiceName — имя службы в SCM; её SID — NT SERVICE\TayraVpn (ServiceSID).
const ServiceName = "TayraVpn"

// ServiceDisplayName — название в «Службах».
const ServiceDisplayName = "Tayra VPN"

// ClientImageName — интерфейс, которого служба принимает в канале: <папка службы>\Tayra.exe.
const ClientImageName = "Tayra.exe"

// Config — параметры службы. Значения по умолчанию — Defaults; все они пишутся в журнал при запуске (LogLines):
// скрытых подстановок нет (правила проекта; docs/07-configuration.md, «Служба Windows»).
type Config struct {
	// DataDir — папка данных: C:\ProgramData\Tayra у службы (из FOLDERID_ProgramData), своя у режима --console.
	DataDir string
	// Console — режим --console: служба запущена в терминале, а не SCM (отладка); журнал — ещё и в stderr.
	Console bool
	// ClientImage — путь интерфейса, которого служба принимает: <папка tayra-service.exe>\Tayra.exe.
	ClientImage string
	// LogMaxBytes — размер файла журнала, после которого он сменяется (service.log → service.log.1).
	LogMaxBytes int64
	// LogKeep — сколько прежних файлов журнала хранить (service.log.1 … service.log.N).
	LogKeep int
	// HelloTimeout — сколько ждать hello после подключения к каналу.
	HelloTimeout time.Duration
	// TunnelDNS — резолвер DNS через туннель (решение Д8, как у службы Android).
	TunnelDNS string
}

// Значения по умолчанию (docs/07-configuration.md, «Служба Windows»):
//   - журнал 1 МиБ и 3 прежних файла — до 4 МиБ на диске; день обычной работы — десятки КиБ;
//   - hello за 5 с — интерфейс шлёт его сразу после подключения; дольше — клиент завис или это не наш клиент, канал
//     освобождается.
const (
	DefaultLogMaxBytes  = 1 << 20
	DefaultLogKeep      = 3
	DefaultHelloTimeout = 5 * time.Second
	// DefaultTunnelDNS — DoH Cloudflare по IP (решение Д8; то же значение у службы Android, docs/07).
	DefaultTunnelDNS = "https://1.1.1.1/dns-query"
)

// Defaults — параметры с папкой данных dataDir и интерфейсом рядом с исполняемым файлом службы exe.
func Defaults(dataDir, exe string, console bool) Config {
	return Config{DataDir: dataDir, Console: console, ClientImage: filepath.Join(filepath.Dir(exe), ClientImageName),
		LogMaxBytes: DefaultLogMaxBytes, LogKeep: DefaultLogKeep, HelloTimeout: DefaultHelloTimeout, TunnelDNS: DefaultTunnelDNS}
}

// StateDir — секреты службы под DPAPI (state\).
func (c Config) StateDir() string { return filepath.Join(c.DataDir, "state") }

// CacheDir — кэш sing-box (cache\; файл удаляется при каждом запуске туннеля).
func (c Config) CacheDir() string { return filepath.Join(c.DataDir, "cache") }

// LogDir — журнал службы (log\).
func (c Config) LogDir() string { return filepath.Join(c.DataDir, "log") }

// LogLines — параметры для журнала при запуске: все значения по умолчанию видны.
func (c Config) LogLines() []string {
	return []string{
		fmt.Sprintf("service %s build %s, ipc protocol %d, console %t", ServiceName, Build, ProtocolVersion, c.Console),
		fmt.Sprintf("data dir %s (state %s, log %s)", c.DataDir, c.StateDir(), c.LogDir()),
		fmt.Sprintf("log: %d bytes per file, %d old files kept; log_retention_days from the app (log.retention), choices %v, "+
			"default %d (memory only, up to %d bytes of this run)", c.LogMaxBytes, c.LogKeep, LogRetentionChoices,
			DefaultLogRetentionDays, LogMemoryBytes),
		fmt.Sprintf("ipc pipes %s and %s, hello within %s; frame limits: service %d bytes, hello %d (body read after the "+
			"client check), requests %d (feed.start %d, its feed %d after base64), %d bytes for request bodies of all "+
			"connections, body within %s",
			CmdPipe, EventsPipe, c.HelloTimeout, MaxFrame, MaxHelloFrame, MaxRequestFrame, MaxStartFeedFrame, MaxStartFeedBytes,
			RequestBudget, FrameBodyTimeout),
		fmt.Sprintf("ipc client accepted: %s, interactive session, the session user, identification level; "+
			"admin tool: tayra-service.exe of this folder, elevated", c.ClientImage),
		// Владелец устройства (owner.go): решение «одно устройство на компьютер, один владелец-пользователь».
		"ipc access: the windows user who passed the device (device.set) controls the vpn; other users: hello and status " +
			"only (vpn_not_owner), and disconnect while the kill switch holds without a tunnel (logged); the admin tool: " +
			"everything, logged; logoff and user switching keep the vpn running",
		fmt.Sprintf("tunnel: wintun adapter %q, auto_route, strict_route off (kill switch: own wfp layer), dns %s, cache %s",
			"Tayra", c.TunnelDNS, c.CacheDir()),
	}
}
