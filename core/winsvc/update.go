package winsvc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/releaselist"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Обновление приложения Windows (docs/08-windows-architecture.md, «Обновление»; VPN-system docs/16, «Выпуск Windows и
// список версий Windows»). Всё делает служба, а не интерфейс:
//
//  1. update.check — список windows/versions.json с dl.tayravpn.com, не вышло — с резервного хранилища сборки
//     (ReleaseMirrorURL); проверка releaselist.Verify ключами сборки (ReleaseListPubKeys): подпись, платформа, срок,
//     откат номера (последний принятый — state\update_sequence); выпуск канала новее своей сборки — «available»;
//  2. update.install — установщик того же выпуска в свою папку ProgramData\Tayra\update (пишут только SYSTEM и служба:
//     интерфейс файл подменить не может), с тех же источников по порядку, с докачкой по Range; размер и SHA-256 из
//     списка; затем под одним открытым дескриптором (файл нельзя изменить до запуска) — SHA-256 ещё раз и Authenticode
//     (signing.go: в подписанной сборке обязательно, в неподписанной — только если выпуск подписан);
//  3. тихий запуск установщика (InstallerArgs) — единственный запуск процесса в службе (updater_windows.go). Установщик
//     останавливает службу (kill switch держит интернет закрытым, пока её нет, если VPN был подключён), ставит файлы и
//     запускает новую службу; она возвращает VPN по сохранённому намерению. Его журнал — update\install.log: новая
//     служба при запуске пишет его хвост в свой журнал и чистит папку (CleanupUpdates).
//
// Интерфейс только показывает состояние (update.state) и передаёт канал из своей настройки update_channel: адреса,
// файлы и пути по каналу не принимаются.

// Методы обновления (contract/ipc).
const (
	// MethodUpdateCheck — начать проверку обновлений канала ({"channel": "stable"}); итог — в update.state.
	MethodUpdateCheck = "update.check"
	// MethodUpdateInstall — скачать, проверить и запустить установщик выпуска, который показала проверка
	// ({"channel": "beta", "version_code": 34}); ход — в update.state.
	MethodUpdateInstall = "update.install"
	// MethodUpdateCancel — отменить скачивание.
	MethodUpdateCancel = "update.cancel"
	// MethodUpdateState — состояние обновления (UpdateState).
	MethodUpdateState = "update.state"
)

// Коды обновления службы (docs/05-errors.md, «Обновления Windows»). Коды списка — releaselist.Code*; остальные — те же
// имена, что у Android, где смысл тот же.
const (
	CodeUpdateOff              = "update_off"
	CodeUpdateBusy             = "update_busy"
	CodeUpdateNotAvailable     = "update_not_available"
	CodeUpdateListUnavailable  = "update_list_unavailable"
	CodeUpdateDownloadFailed   = "update_download_failed"
	CodeUpdateStorageFailed    = "update_storage_failed"
	CodeUpdateSizeMismatch     = "update_size_mismatch"
	CodeUpdateHashMismatch     = "update_hash_mismatch"
	CodeUpdateSignatureInvalid = "update_signature_invalid"
	CodeUpdateInstallerFailed  = "update_installer_failed"
)

// UpdateCodes — коды, которые служба отдаёт по обновлению (сверка со схемой и docs/05).
var UpdateCodes = []string{CodeUpdateOff, CodeUpdateBusy, CodeUpdateNotAvailable, CodeUpdateListUnavailable,
	releaselist.CodeListInvalid, releaselist.CodeListSignatureInvalid, releaselist.CodeListWrongApp, releaselist.CodeListExpired,
	releaselist.CodeListRollback, CodeUpdateDownloadFailed, CodeUpdateStorageFailed, CodeUpdateSizeMismatch,
	CodeUpdateHashMismatch, CodeUpdateSignatureInvalid, CodeUpdateInstallerFailed}

// Фазы обновления (UpdateState.Phase).
const (
	UpdateOff         = "off"
	UpdateIdle        = "idle"
	UpdateChecking    = "checking"
	UpdateUpToDate    = "up_to_date"
	UpdateAvailable   = "available"
	UpdateDownloading = "downloading"
	UpdateVerifying   = "verifying"
	UpdateInstalling  = "installing"
)

// UpdatePhases — все фазы (сверка со схемой).
var UpdatePhases = []string{UpdateOff, UpdateIdle, UpdateChecking, UpdateUpToDate, UpdateAvailable, UpdateDownloading,
	UpdateVerifying, UpdateInstalling}

// UpdateCheckParams — параметры update.check.
type UpdateCheckParams struct {
	Channel string `json:"channel"`
}

// UpdateInstallParams — параметры update.install: канал и номер сборки выпуска, который видел пользователь.
type UpdateInstallParams struct {
	Channel     string `json:"channel"`
	VersionCode int64  `json:"version_code"`
}

// UpdateRelease — выпуск для экрана обновления (без адреса: его интерфейс не использует).
type UpdateRelease struct {
	Version      string            `json:"version"`
	VersionCode  int64             `json:"version_code"`
	Published    string            `json:"published"`
	SizeBytes    int64             `json:"size_bytes"`
	SHA256       string            `json:"sha256"`
	Authenticode string            `json:"authenticode"`
	Notes        map[string]string `json:"notes,omitempty"`
}

// UpdateState — ответ update.state (и update.check, update.install, update.cancel): фаза, канал, своя сборка, выпуск
// (available и дальше), скачано байт, последний отказ (новое действие его сбрасывает), время последней удачной проверки.
// Отказ не меняет фазу на «ошибку»: фаза остаётся той, что была до действия (как у приложения Android).
type UpdateState struct {
	Phase         string         `json:"phase"`
	Channel       string         `json:"channel"`
	InstalledCode int64          `json:"installed_code"`
	Release       *UpdateRelease `json:"release"`
	Received      int64          `json:"received"`
	FromMirror    bool           `json:"from_mirror"`
	Error         *Error         `json:"error"`
	CheckedAtMS   int64          `json:"checked_at_ms"`
	// Authenticode — проверяет ли эта сборка подпись установщика: "required" (подписанная сборка), "if_signed"
	// (неподписанная: только у подписанного выпуска).
	Authenticode string `json:"authenticode"`
}

// StoreUpdateSequence — номер последнего принятого списка версий Windows (state\, откат).
const StoreUpdateSequence = "update_sequence"

// Значения по умолчанию обновления (docs/07-configuration.md, «Служба Windows»: обновления):
//   - UpdateListTimeout — ответ источника списка (сотни байт) целиком;
//   - UpdateIdleTimeout — нет ни одного байта установщика дольше — источник считается зависшим, следующий (с докачкой);
//     как UPDATE_DOWNLOAD_IDLE_SECONDS приложения Android;
//   - UpdateListMaxBytes — предел файла списка.
const (
	UpdateListTimeout  = 20 * time.Second
	UpdateIdleTimeout  = 30 * time.Second
	UpdateListMaxBytes = 1 << 20
)

// UpdateDirName — папка загрузки обновлений в папке данных службы; InstallLogName — журнал установщика в ней.
const (
	UpdateDirName  = "update"
	InstallLogName = "install.log"
)

// InstallerArgs — параметры тихого запуска установщика Inno Setup (app/windows/installer/tayra.iss): без окон и
// вопросов, без перезагрузки и без отмены; программы, держащие файлы (Tayra.exe пользователей), закрываются
// (Restart Manager) и не перезапускаются им — интерфейс пользователь откроет сам; журнал — logPath; /TAYRAUPDATE —
// запуск службой (установщик пишет это в журнал и не спрашивает про данные). Значения — в журнале службы при запуске.
func InstallerArgs(logPath string) []string {
	return []string{"/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/NOCANCEL", "/SP-", "/CLOSEAPPLICATIONS",
		"/NORESTARTAPPLICATIONS", "/LOG=" + logPath, "/TAYRAUPDATE"}
}

// CommandLine — командная строка Windows для exe и args по правилам CommandLineToArgvW (как windows.ComposeCommandLine
// и syscall.EscapeArg): кавычки вокруг аргументов с пробелами, табуляцией или кавычкой, обратные косые перед кавычкой
// удваиваются. Кросс-платформенная, чтобы тест шёл на Linux.
func CommandLine(exe string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	for _, a := range append([]string{exe}, args...) {
		parts = append(parts, escapeArg(a))
	}
	return strings.Join(parts, " ")
}

func escapeArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			slashes++
			continue
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
		default:
			b.WriteString(strings.Repeat(`\`, slashes))
		}
		slashes = 0
		b.WriteRune(r)
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}

// buildCodeRe — Build службы из CI: «1.2.3+45» (тег) или «1.2.3+45-<коммит>».
var buildCodeRe = regexp.MustCompile(`^\d+\.\d+\.\d+\+(\d+)(-[0-9a-f]{7,40})?$`)

// BuildCode — номер сборки (+N из app/pubspec.yaml) из Build; не разбирается (сборка «dev» не из CI) — 0 и причина.
func BuildCode(build string) (int64, error) {
	m := buildCodeRe.FindStringSubmatch(build)
	if m == nil {
		return 0, fmt.Errorf("build %q is not <version>+<code>[-<commit>] (not a CI build)", build)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("build %q: code is not a positive number", build)
	}
	return n, nil
}

// InstallerCheck — проверка установщика под открытым дескриптором (updater_windows.go) перед запуском: f — файл,
// открытый только на чтение без права записи для других; ошибка — отказ запуска.
type InstallerCheck func(f *os.File) error

// InstallerLauncher — открыть установщик path так, чтобы его нельзя было изменить, вызвать check и, если он прошёл,
// запустить установщик с args (updater_windows.go). В тестах — подделка: процессы тесты не запускают.
type InstallerLauncher func(path string, args []string, check InstallerCheck) error

// AuthenticodeCheck — проверка подписи установщика для выпуска e (signing.go); nil — проверки нет (так сказано в
// журнале).
type AuthenticodeCheck func(path string, e releaselist.Entry) error

// UpdaterConfig — параметры обновления службы.
type UpdaterConfig struct {
	// Keys — открытые ключи списка (ReleaseListPubKeys сборки); пусто — обновления выключены (UpdateOff).
	Keys []ed25519.PublicKey
	// Mirror — резервное хранилище (ReleaseMirrorURL сборки, копия dl.tayravpn.com по тем же путям); nil — нет.
	Mirror *url.URL
	// Installed — своя сборка (BuildCode); 0 — сборка не из CI, обновления выключены.
	Installed int64
	// Dir — папка загрузки (ProgramData\Tayra\update).
	Dir         string
	UserAgent   string
	ListTimeout time.Duration
	IdleTimeout time.Duration
	// Authenticode — проверка подписи (Signing.InstallerCheck); AuthenticodeMode — её режим для UpdateState.
	Authenticode     AuthenticodeCheck
	AuthenticodeMode string
	// Started — установщик запущен (текст для журнала событий Windows, событие EventUpdateStarted); nil — только
	// строка service.log.
	Started func(msg string)
}

// Updater — обновление службы: одно действие за раз (проверка или загрузка с установкой).
type Updater struct {
	cfg    UpdaterConfig
	client *http.Client
	store  service.Store
	log    engine.Logger
	launch InstallerLauncher
	now    func() time.Time

	mu     sync.Mutex
	st     UpdateState
	entry  *releaselist.Entry
	busy   bool
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewUpdater — обновление с параметрами cfg; клиент HTTP — свой (сроки — у каждого запроса), launch — запуск установщика.
func NewUpdater(cfg UpdaterConfig, client *http.Client, store service.Store, log engine.Logger, launch InstallerLauncher) *Updater {
	u := &Updater{cfg: cfg, client: client, store: store, log: log, launch: launch, now: time.Now}
	u.st = UpdateState{Phase: UpdateIdle, InstalledCode: cfg.Installed, Authenticode: cfg.AuthenticodeMode}
	if !u.enabled() {
		u.st.Phase = UpdateOff
	}
	return u
}

func (u *Updater) enabled() bool { return len(u.cfg.Keys) > 0 && u.cfg.Installed > 0 }

// LogLines — параметры обновления для журнала при запуске (адрес резервного хранилища не пишется: он не публикуется).
func (u *Updater) LogLines() []string {
	keys := make([]string, 0, len(u.cfg.Keys))
	for _, k := range u.cfg.Keys {
		keys = append(keys, releaselist.KeyID(k))
	}
	mirror := "not set (RELEASE_MIRROR_URL)"
	if u.cfg.Mirror != nil {
		mirror = "set"
	}
	state := "on"
	switch {
	case len(u.cfg.Keys) == 0:
		state = "off: no release list keys in this build (RELEASE_LIST_PUBKEYS)"
	case u.cfg.Installed == 0:
		state = "off: the build is not from CI, its build number is unknown"
	}
	return []string{
		fmt.Sprintf("updates: %s; list %s/%s, keys [%s], mirror %s, panel copy /dl/windows/ planned; list within %s, installer "+
			"idle %s; folder %s; installed build %d", state, releaselist.DownloadOrigin, releaselist.ListPath, strings.Join(keys, ","),
			mirror, u.cfg.ListTimeout, u.cfg.IdleTimeout, u.cfg.Dir, u.cfg.Installed),
		"updates: installer started silently by the service: " + CommandLine(`<update folder>\<installer>.exe`, InstallerArgs(`<update folder>\`+InstallLogName)),
	}
}

// State — состояние обновления сейчас.
func (u *Updater) State() UpdateState {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.stateLocked()
}

func (u *Updater) stateLocked() UpdateState {
	st := u.st
	if st.Error != nil {
		e := *st.Error
		st.Error = &e
	}
	return st
}

// Wait — дождаться конца начатого действия (остановка службы, тесты).
func (u *Updater) Wait() { u.wg.Wait() }

// Close — отменить загрузку и дождаться конца действия.
func (u *Updater) Close() {
	u.Cancel()
	u.Wait()
}

// begin — начать действие: обновления включены и ничего не идёт; иначе ошибка с кодом.
func (u *Updater) begin(phase string) error {
	if !u.enabled() {
		return errorf(CodeUpdateOff, "updates are off in this build (release list keys or a CI build number are missing)")
	}
	if u.busy {
		return errorf(CodeUpdateBusy, "%s is in progress", u.st.Phase)
	}
	u.busy = true
	u.st.Error = nil
	u.st.Phase = phase
	u.wg.Add(1)
	return nil
}

// finish — конец действия: фаза phase, отказ err (nil — без отказа).
func (u *Updater) finish(phase string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.busy = false
	u.cancel = nil
	u.st.Phase = phase
	if err != nil {
		u.st.Error = toError(err)
		u.log.Log(engine.LevelWarn, "update: "+redact.Line(u.st.Error.Error())+" (the vpn is not affected)")
	}
	u.wg.Done()
}

func toError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var le *releaselist.Error
	if errors.As(err, &le) {
		return &Error{Code: le.Code, Message: le.Message}
	}
	return &Error{Code: CodeUpdateDownloadFailed, Message: err.Error()}
}

// Check — начать проверку канала channel (update.check); ответ — состояние сразу после начала.
func (u *Updater) Check(channel string) (UpdateState, error) {
	if _, err := (releaselist.List{}).For(channel); err != nil {
		return UpdateState{}, errorf(CodeFrameInvalid, "%v", err)
	}
	u.mu.Lock()
	back := u.st.Phase
	if err := u.begin(UpdateChecking); err != nil {
		u.mu.Unlock()
		return UpdateState{}, err
	}
	u.st.Channel = channel
	st := u.stateLocked()
	u.mu.Unlock()
	go u.check(channel, back)
	return st, nil
}

func (u *Updater) check(channel, back string) {
	list, err := u.fetchList()
	if err != nil {
		if back == UpdateChecking {
			back = UpdateIdle
		}
		u.finish(back, err)
		return
	}
	e, err := list.For(channel)
	if err != nil {
		u.finish(back, err)
		return
	}
	u.mu.Lock()
	u.st.CheckedAtMS = u.now().UnixMilli()
	if e == nil || e.VersionCode <= u.cfg.Installed {
		if e == nil {
			u.log.Log(engine.LevelInfo, fmt.Sprintf("update: channel %s has no release", channel))
		} else {
			u.log.Log(engine.LevelInfo, fmt.Sprintf("update: up to date: %s has %s (%d), installed build %d", channel, e.Version,
				e.VersionCode, u.cfg.Installed))
		}
		u.entry, u.st.Release = nil, nil
		u.mu.Unlock()
		u.finish(UpdateUpToDate, nil)
		return
	}
	u.entry = e
	u.st.Release = &UpdateRelease{Version: e.Version, VersionCode: e.VersionCode, Published: e.Published, SizeBytes: e.SizeBytes,
		SHA256: e.SHA256, Authenticode: e.Authenticode, Notes: e.Notes}
	u.log.Log(engine.LevelInfo, fmt.Sprintf("update: %s (%d) is available in %s, %d bytes, authenticode %s", e.Version, e.VersionCode,
		channel, e.SizeBytes, e.Authenticode))
	u.mu.Unlock()
	u.finish(UpdateAvailable, nil)
}

// source — источник: имя для журнала (без адреса) и адрес.
type source struct {
	name string
	url  string
}

// sources — основной адрес и резервное хранилище (путь — от корня источника, как на dl.tayravpn.com). Копия на
// панели (/dl/windows/) — в плане (VPN-system docs/16).
func (u *Updater) sources(primary string) []source {
	out := []source{{name: "primary", url: primary}}
	if u.cfg.Mirror != nil {
		p, err := url.Parse(primary)
		if err == nil {
			out = append(out, source{name: "mirror", url: u.cfg.Mirror.ResolveReference(&url.URL{Path: strings.TrimPrefix(p.Path, "/")}).String()})
		}
	}
	return out
}

func (u *Updater) fetchList() (releaselist.List, error) {
	min, err := u.sequence()
	if err != nil {
		u.log.Log(engine.LevelError, "update: the last accepted list number is not readable, a list of any number is accepted once: "+
			redact.Line(err.Error()))
	}
	srcs := u.sources(releaselist.DownloadOrigin + "/" + releaselist.ListPath)
	if len(srcs) == 1 {
		u.log.Log(engine.LevelWarn, "update: only the primary can be asked: no mirror (RELEASE_MIRROR_URL not set in this build)")
	}
	var verifyErr, last error
	for i, s := range srcs {
		body, err := u.getList(s.url)
		if err == nil {
			var l releaselist.List
			l, err = releaselist.Verify(body, u.cfg.Keys, u.now(), min, func(n string) { u.log.Log(engine.LevelWarn, "update: "+n) })
			if err == nil {
				if l.Sequence > min {
					if serr := u.store.Save(StoreUpdateSequence, []byte(strconv.FormatInt(l.Sequence, 10))); serr != nil {
						u.log.Log(engine.LevelError, "update: the list number is not saved (rollback check weaker until the next save): "+
							redact.Line(serr.Error()))
					}
				}
				u.log.Log(engine.LevelInfo, fmt.Sprintf("update: version list %d accepted from the %s (key %s, valid until %s)", l.Sequence,
					s.name, l.KeyID, l.ExpiresAt.Format(time.RFC3339)))
				return l, nil
			}
			if verifyErr == nil {
				verifyErr = err
			}
		}
		last = err
		next := ": no more sources"
		if i+1 < len(srcs) {
			next = ": trying the " + srcs[i+1].name
		}
		u.log.Log(engine.LevelWarn, fmt.Sprintf("update: the version list from the %s is not accepted (%s)%s", s.name,
			redact.Line(toError(err).Error()), next))
	}
	// Отказ проверки важнее «не ответил»: подменённый или старый список пользователь должен увидеть.
	if verifyErr != nil {
		return releaselist.List{}, verifyErr
	}
	return releaselist.List{}, last
}

func (u *Updater) sequence() (int64, error) {
	b, err := u.store.Load(StoreUpdateSequence)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", StoreUpdateSequence, err)
	}
	return n, nil
}

func (u *Updater) getList(src string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), u.cfg.ListTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, errorf(CodeUpdateListUnavailable, "request: %v", err)
	}
	req.Header.Set("User-Agent", u.cfg.UserAgent)
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, errorf(CodeUpdateListUnavailable, "no answer: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // тело читается ниже целиком; ошибка закрытия ничего не меняет
	if resp.StatusCode != http.StatusOK {
		return nil, errorf(CodeUpdateListUnavailable, "HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, UpdateListMaxBytes+1))
	if err != nil {
		return nil, errorf(CodeUpdateListUnavailable, "read: %v", err)
	}
	if len(b) > UpdateListMaxBytes {
		return nil, errorf(releaselist.CodeListInvalid, "the version list is over %d bytes", UpdateListMaxBytes)
	}
	return b, nil
}

// Install — скачать, проверить и запустить установщик выпуска code канала channel (update.install): тот выпуск, что
// показала последняя проверка; иначе update_not_available (проверьте снова).
func (u *Updater) Install(channel string, code int64) (UpdateState, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	e := u.entry
	if e == nil || u.st.Phase != UpdateAvailable || u.st.Channel != channel || e.VersionCode != code {
		if u.busy {
			return UpdateState{}, errorf(CodeUpdateBusy, "%s is in progress", u.st.Phase)
		}
		return UpdateState{}, errorf(CodeUpdateNotAvailable, "%s build %d is not the release the last check offered: check again",
			channel, code)
	}
	if err := u.begin(UpdateDownloading); err != nil {
		return UpdateState{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel
	u.st.Received, u.st.FromMirror = 0, false
	go u.install(ctx, *e)
	return u.stateLocked(), nil
}

// Cancel — отменить скачивание (update.cancel); не скачивается — ничего.
func (u *Updater) Cancel() {
	u.mu.Lock()
	c := u.cancel
	downloading := u.st.Phase == UpdateDownloading
	u.mu.Unlock()
	if c != nil && downloading {
		c()
	}
}

func (u *Updater) install(ctx context.Context, e releaselist.Entry) {
	path, err := u.download(ctx, e)
	if errors.Is(err, context.Canceled) {
		u.log.Log(engine.LevelInfo, "update: download cancelled")
		u.finish(UpdateAvailable, nil)
		return
	}
	if err != nil {
		u.finish(UpdateAvailable, err)
		return
	}
	u.set(func(st *UpdateState) { st.Phase = UpdateVerifying })
	logPath := filepath.Join(u.cfg.Dir, InstallLogName)
	check := func(f *os.File) error { return u.verifyInstaller(f, path, e) }
	if err := u.launch(path, InstallerArgs(logPath), check); err != nil {
		removeQuiet(path, u.log)
		u.finish(UpdateAvailable, err)
		return
	}
	u.log.Log(engine.LevelInfo, fmt.Sprintf("update: installer of %s (%d) started; it stops this service, installs and starts the new one "+
		"(its log: %s)", e.Version, e.VersionCode, logPath))
	if u.cfg.Started != nil {
		u.cfg.Started(fmt.Sprintf("Tayra VPN service: the installer of %s (%d) is started", e.Version, e.VersionCode))
	}
	u.finish(UpdateInstalling, nil)
}

func (u *Updater) set(f func(*UpdateState)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	f(&u.st)
}

// verifyInstaller — под дескриптором f, который не даёт изменить файл: размер и SHA-256 из списка ещё раз, затем
// Authenticode (если проверка есть в этой сборке).
func (u *Updater) verifyInstaller(f *os.File, path string, e releaselist.Entry) error {
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return errorf(CodeUpdateStorageFailed, "read the installer: %v", err)
	}
	if n != e.SizeBytes {
		return errorf(CodeUpdateSizeMismatch, "the installer is %d bytes, the list has %d", n, e.SizeBytes)
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != e.SHA256 {
		return errorf(CodeUpdateHashMismatch, "the installer sha256 %s, the list has %s", sum, e.SHA256)
	}
	if u.cfg.Authenticode == nil {
		u.log.Log(engine.LevelWarn, "update: the installer signature (authenticode) is not checked in this build: size and sha256 "+
			"from the signed version list match")
		return nil
	}
	return u.cfg.Authenticode(path, e)
}

// download — установщик выпуска e в Dir: источники по порядку, обрыв или простой — следующий с докачкой по Range;
// размер и SHA-256 из списка. Готовый файл — Dir\<имя из адреса>.
func (u *Updater) download(ctx context.Context, e releaselist.Entry) (string, error) {
	if err := os.MkdirAll(u.cfg.Dir, 0o700); err != nil {
		return "", errorf(CodeUpdateStorageFailed, "update folder: %v", err)
	}
	path := filepath.Join(u.cfg.Dir, e.FileName())
	part := path + ".part"
	removeQuiet(part, u.log)
	removeQuiet(path, u.log)
	p := &partial{path: part, h: sha256.New()}
	srcs := u.sources(e.URL)
	var failure error
	for i, s := range srcs {
		if i > 0 {
			u.set(func(st *UpdateState) { st.FromMirror = true })
		}
		err := u.fetchFile(ctx, s, p, e)
		if err == nil {
			failure = nil
			break
		}
		if errors.Is(err, context.Canceled) {
			removeQuiet(part, u.log)
			return "", err
		}
		failure = err
		// Файл не сошёлся — с начала; обрыв или простой — следующий источник продолжит с того же места.
		if toError(err).Code != CodeUpdateDownloadFailed {
			p.reset(u.log)
		}
		next := ": no more sources"
		if i+1 < len(srcs) {
			next = fmt.Sprintf(": trying the %s from byte %d", srcs[i+1].name, p.got)
		}
		u.log.Log(engine.LevelWarn, fmt.Sprintf("update: the installer from the %s failed (%s)%s", s.name, redact.Line(toError(err).Error()), next))
	}
	if failure != nil {
		removeQuiet(part, u.log)
		return "", failure
	}
	if sum := hex.EncodeToString(p.h.Sum(nil)); sum != e.SHA256 {
		removeQuiet(part, u.log)
		return "", errorf(CodeUpdateHashMismatch, "sha256 %s, the list has %s", sum, e.SHA256)
	}
	if err := os.Rename(part, path); err != nil {
		removeQuiet(part, u.log)
		return "", errorf(CodeUpdateStorageFailed, "rename: %v", err)
	}
	u.log.Log(engine.LevelInfo, fmt.Sprintf("update: %s (%d) downloaded, size and sha256 match the list", e.Version, e.VersionCode))
	return path, nil
}

// partial — скачанная часть установщика: файл .part, сколько байт и SHA-256 этих байт.
type partial struct {
	path string
	got  int64
	h    interface {
		io.Writer
		Sum([]byte) []byte
		Reset()
	}
}

func (p *partial) reset(log engine.Logger) {
	removeQuiet(p.path, log)
	p.got = 0
	p.h.Reset()
}

// fetchFile — один источник: с байта p.got (Range); 206 с тем же началом — дописать, 200 — с начала (источник докачку
// не поддерживает, строка журнала). Нет байтов дольше IdleTimeout — update_download_failed, скачанное остаётся.
func (u *Updater) fetchFile(parent context.Context, s source, p *partial, e releaselist.Entry) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return errorf(CodeUpdateDownloadFailed, "request: %v", err)
	}
	req.Header.Set("User-Agent", u.cfg.UserAgent)
	if p.got > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", p.got))
	}
	idle := time.AfterFunc(u.cfg.IdleTimeout, cancel)
	defer idle.Stop()
	resp, err := u.client.Do(req)
	if err != nil {
		return u.netErr(parent, err)
	}
	defer resp.Body.Close() //nolint:errcheck // тело читается ниже; ошибка закрытия ничего не меняет
	switch {
	case p.got > 0 && resp.StatusCode == http.StatusPartialContent:
		if start := rangeStart(resp.Header.Get("Content-Range")); start != p.got {
			return errorf(CodeUpdateDownloadFailed, "Content-Range starts at %d, not at %d", start, p.got)
		}
		u.log.Log(engine.LevelInfo, fmt.Sprintf("update: the %s continues the download from byte %d of %d", s.name, p.got, e.SizeBytes))
	case resp.StatusCode == http.StatusOK:
		if p.got > 0 {
			u.log.Log(engine.LevelInfo, fmt.Sprintf("update: the %s does not resume downloads: starting the file again", s.name))
			p.reset(u.log)
		}
	default:
		return errorf(CodeUpdateDownloadFailed, "HTTP %d", resp.StatusCode)
	}
	flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if p.got > 0 {
		flag = os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(p.path, flag, 0o600)
	if err != nil {
		return errorf(CodeUpdateStorageFailed, "open: %v", err)
	}
	buf := make([]byte, 64<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			idle.Reset(u.cfg.IdleTimeout)
			if p.got+int64(n) > e.SizeBytes {
				return errors.Join(errorf(CodeUpdateSizeMismatch, "more than %d bytes", e.SizeBytes), f.Close())
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				return errors.Join(errorf(CodeUpdateStorageFailed, "write: %v", werr), f.Close())
			}
			if _, herr := p.h.Write(buf[:n]); herr != nil {
				return errors.Join(herr, f.Close())
			}
			p.got += int64(n)
			got := p.got
			u.set(func(st *UpdateState) { st.Received = got })
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return errors.Join(u.netErr(parent, rerr), f.Close())
		}
	}
	if err := f.Close(); err != nil {
		return errorf(CodeUpdateStorageFailed, "close: %v", err)
	}
	if p.got != e.SizeBytes {
		return errorf(CodeUpdateSizeMismatch, "%d bytes, the list has %d", p.got, e.SizeBytes)
	}
	return nil
}

// netErr — ошибка сети: отмена пользователем — context.Canceled как есть; простой (отменил таймер) или обрыв —
// update_download_failed.
func (u *Updater) netErr(parent context.Context, err error) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if errors.Is(err, context.Canceled) {
		return errorf(CodeUpdateDownloadFailed, "no data for %s", u.cfg.IdleTimeout)
	}
	return errorf(CodeUpdateDownloadFailed, "connection: %v", err)
}

var contentRangeRe = regexp.MustCompile(`^bytes (\d+)-\d+/(\d+|\*)$`)

func rangeStart(v string) int64 {
	m := contentRangeRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return -1
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

func removeQuiet(path string, log engine.Logger) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Log(engine.LevelWarn, "update: "+filepath.Base(path)+" is not removed: "+redact.Line(err.Error()))
	}
}

// CleanupUpdates — при запуске службы: хвост журнала прошлой установки (до 40 строк) — в журнал службы, затем файлы
// папки загрузки удаляются (установщик уже отработал или не запускался). Папки нет — ничего.
func CleanupUpdates(dir string, log engine.Logger) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		log.Log(engine.LevelWarn, "update: the update folder is not readable: "+redact.Line(err.Error()))
		return
	}
	if b, err := os.ReadFile(filepath.Join(dir, InstallLogName)); err == nil {
		lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n")
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		log.Log(engine.LevelInfo, fmt.Sprintf("update: the last installer log (%s, last %d lines):", InstallLogName, len(lines)))
		for _, l := range lines {
			log.Log(engine.LevelInfo, "installer: "+redact.Line(l))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Log(engine.LevelWarn, "update: the installer log is not readable: "+redact.Line(err.Error()))
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			log.Log(engine.LevelWarn, "update: "+e.Name()+" is not removed: "+redact.Line(err.Error()))
			continue
		}
		n++
	}
	if n > 0 {
		log.Log(engine.LevelInfo, fmt.Sprintf("update: %d file(s) of the update folder removed", n))
	}
}
