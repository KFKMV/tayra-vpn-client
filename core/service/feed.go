package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// Source — откуда служба берёт ленту native-v1: адрес ленты устройства с токеном (секрет: в журнал и наружу не идёт,
// хранится в state\ под DPAPI). Перебор резервных адресов подписок (sub_endpoints, как у Android FeedSource) — W2
// вместе со входом на Windows; сейчас — один адрес.
type Source struct {
	FeedURL string `json:"feed_url"`
}

// CodeFeedSourceInvalid — адрес ленты не https://хост/… (device.set): служба его не сохраняет.
const CodeFeedSourceInvalid = "feed_source_invalid"

// Коды службы (docs/05-errors.md, «VPN-служба»): те же, что у службы Android.
const (
	CodeFeedSourceMissing     = "feed_source_missing"
	CodeFeedMissing           = "feed_missing"
	CodeNoWorkingEndpoint     = "no_working_endpoint"
	CodePlaceNotResponding    = "place_not_responding"
	CodeProtocolNotResponding = "protocol_not_responding"
	CodeNetworkUnavailable    = "network_unavailable"
	CodeWGKeyStoreFailed      = "wg_key_store_failed"
	// CodeKillSwitchFailed — WFP не поставил или не снял kill switch (Windows): без него служба не подключает.
	CodeKillSwitchFailed = "kill_switch_failed"
)

// Коды запроса ленты (как у клиента API и службы Android, docs/05-errors.md, «Клиент API»).
const (
	FeedNetwork         = "network"
	FeedResponseInvalid = "response_invalid"
)

// Validate — адрес ленты годится: https, есть хост, без пользователя и фрагмента. Текст ошибки — без самого адреса.
func (s Source) Validate() error {
	u, err := url.Parse(s.FeedURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return &CodeError{Code: CodeFeedSourceInvalid, Message: "feed url must be https://host/… without user and fragment"}
	}
	return nil
}

// CodeError — ошибка службы с постоянным кодом (уходит интерфейсу этим кодом).
type CodeError struct {
	Code    string
	Message string
}

func (e *CodeError) Error() string { return e.Code + ": " + e.Message }

// Code — код ошибки службы или ядра; "" — кода нет.
func Code(err error) string {
	var ce *CodeError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return coreerr.Code(err)
}

func codeErr(code, format string, args ...any) error {
	return &CodeError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Fetcher — запрос ленты: GET адреса ленты с If-None-Match. Ответ 304 — body nil (лента не изменилась).
type Fetcher struct {
	Client    *http.Client
	UserAgent string
}

// FeedTimeout — срок запроса ленты, когда сохранённой нет (как TAYRA_API_TIMEOUT_SECONDS Android, 20 с); есть
// сохранённая — Config.ConnectFeedWait.
const FeedTimeout = 20 * time.Second

// FeedMaxBytes — предел тела ленты: больше — response_invalid (лента — сотни КиБ).
const FeedMaxBytes = 8 << 20

// Fetch — лента. Ошибка — *CodeError: network, http_<статус>, response_invalid; текст — без адреса (redact).
func (f Fetcher) Fetch(ctx context.Context, src Source, etag string) (body []byte, newETag string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.FeedURL, nil)
	if err != nil {
		return nil, "", codeErr(CodeFeedSourceInvalid, "feed request: %s", redact.Line(err.Error()))
	}
	req.Header.Set("User-Agent", f.UserAgent)
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, "", codeErr(FeedNetwork, "feed request: %s", redact.Line(err.Error()))
	}
	defer resp.Body.Close() //nolint:errcheck // тело прочитано или запрос уже провален; ошибка закрытия ничего не меняет
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return nil, etag, nil
	case resp.StatusCode != http.StatusOK:
		return nil, "", codeErr(fmt.Sprintf("http_%d", resp.StatusCode), "feed request: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, FeedMaxBytes+1))
	if err != nil {
		return nil, "", codeErr(FeedNetwork, "feed body: %s", redact.Line(err.Error()))
	}
	if len(b) > FeedMaxBytes {
		return nil, "", codeErr(FeedResponseInvalid, "feed is larger than %d bytes", FeedMaxBytes)
	}
	if _, err := nativev1.Parse(b); err != nil {
		return nil, "", codeErr(FeedResponseInvalid, "feed is not native-v1: %s", redact.Line(err.Error()))
	}
	return b, strings.TrimSpace(resp.Header.Get("ETag")), nil
}

// savedFeed — лента в хранилище службы (тело как есть, ETag и когда получена).
type savedFeed struct {
	Body      json.RawMessage `json:"body"`
	ETag      string          `json:"etag"`
	FetchedAt time.Time       `json:"fetched_at"`
}

// FeedView — лента для экранов интерфейса (feed.state и feed.refresh, как FeedState службы Android): тело как есть,
// ETag и когда получена. FromCache — панель в последнем запросе ленту не подтвердила (не ответила или отказала), и это
// сохранённая; ErrorCode — код того отказа (network, http_<статус>, response_invalid, feed_source_missing). Тело — только
// интерфейсу владельца устройства (core/winsvc, «Владелец»); в журнал не пишется.
type FeedView struct {
	Body            []byte `json:"body,omitempty"`
	ETag            string `json:"etag,omitempty"`
	FetchedAtMillis int64  `json:"fetched_at_ms,omitempty"`
	FromCache       bool   `json:"from_cache"`
	ErrorCode       string `json:"error_code,omitempty"`
}

// FeedHost — хост и порт адреса ленты устройства (без схемы, пути и токена) для проверки сети мимо туннеля службы
// Windows (core/winsvc, netcheck.go): порт — из адреса, нет в адресе — 443 (https). Адреса нет — feed_source_missing.
// Хост — параметр сервера: в журнал он не пишется.
func (m *Machine) FeedHost() (string, int, error) {
	src, err := m.source()
	if err != nil {
		return "", 0, err
	}
	u, err := url.Parse(src.FeedURL)
	if err != nil || u.Hostname() == "" {
		return "", 0, &CodeError{Code: CodeFeedSourceInvalid, Message: "the saved feed url has no host"}
	}
	port := 443
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port <= 0 || port > 65535 {
			return "", 0, &CodeError{Code: CodeFeedSourceInvalid, Message: "the saved feed url has an invalid port"}
		}
	}
	return u.Hostname(), port, nil
}

// Feed — сохранённая лента и итог последнего запроса (feed.state): без запроса к панели.
func (m *Machine) Feed() FeedView {
	return m.feedView(m.saved())
}

func (m *Machine) feedView(saved savedFeed, have bool) FeedView {
	m.mu.Lock()
	code := m.lastFeedErr
	m.mu.Unlock()
	v := FeedView{ErrorCode: code}
	if have {
		v.Body, v.ETag, v.FetchedAtMillis = saved.Body, saved.ETag, saved.FetchedAt.UnixMilli()
		v.FromCache = code != ""
	}
	return v
}

// RefreshFeed — запрос ленты по ETag сейчас (feed.refresh: экраны «Подключить», места, протоколы, настройки устройства).
// Отказ запроса — не ошибка, а ErrorCode в ответе с сохранённой лентой (как refreshFeed Android); ошибка — только сбой
// хранилища. Новая лента сохраняется (номер ленты в состоянии растёт); при отключённом VPN — и варианты в состоянии,
// при подключённом или подключающемся VPN её применяет работающий туннель (feedArrived, apply.go; docs/08, «Служба:
// автомат»).
func (m *Machine) RefreshFeed(ctx context.Context) (FeedView, error) {
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	saved, have := m.saved()
	src, err := m.source()
	if err != nil {
		if Code(err) != CodeFeedSourceMissing {
			return FeedView{}, err
		}
		m.noteFeedErr(CodeFeedSourceMissing)
		return m.feedView(saved, have), nil
	}
	start := time.Now()
	fctx, cancel := context.WithTimeout(ctx, FeedTimeout)
	body, etag, err := m.feeds.Fetch(fctx, src, map[bool]string{true: saved.ETag, false: ""}[have])
	cancel()
	switch {
	case err == nil && body == nil && have:
		m.noteFeedErr("")
		m.log.Log(engine.LevelInfo, fmt.Sprintf("feed refresh: answered in %d ms: not modified", time.Since(start).Milliseconds()))
	case err == nil && body != nil:
		m.noteFeedErr("")
		saved, have = m.keepFeed(body, etag), true
		m.log.Log(engine.LevelInfo, fmt.Sprintf("feed refresh: answered in %d ms: new feed (%d bytes)", time.Since(start).Milliseconds(), len(body)))
		m.feedArrived(body)
	case err == nil:
		// 304 без сохранённой ленты: ответ не по правилам (запрос шёл без If-None-Match).
		m.noteFeedErr(FeedResponseInvalid)
		m.log.Log(engine.LevelWarn, "feed refresh: the panel answered not modified, but there is no saved feed")
	default:
		code := cmpOr(Code(err), FeedNetwork)
		m.noteFeedErr(code)
		m.log.Log(engine.LevelWarn, fmt.Sprintf("feed refresh failed (%s)%s: %s", code,
			map[bool]string{true: ", the saved feed stays", false: ", no saved feed"}[have], redact.Line(err.Error())))
	}
	return m.feedView(saved, have), nil
}

// AdoptStartFeed — стартовая лента из упаковки входа через бота (Windows, feed.start; docs/08, «Вход на Windows»):
// verify проверяет подпись панели для адреса ленты устройства, который у службы уже есть (device.set), и только тогда
// лента разбирается и сохраняется как своя — без ETag: следующий запрос по адресу устройства получит полную ленту.
// Адреса ленты нет — feed_source_missing; подпись не та — ошибка verify с её кодом; лента не разбирается — код разбора.
func (m *Machine) AdoptStartFeed(body []byte, verify func(feedURL string) error) (FeedView, error) {
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	src, err := m.source()
	if err != nil {
		return FeedView{}, err
	}
	if err := verify(src.FeedURL); err != nil {
		return FeedView{}, err
	}
	if _, err := inspect(body); err != nil {
		return FeedView{}, err
	}
	saved := m.keepFeed(body, "")
	m.feedArrived(body)
	m.log.Log(engine.LevelInfo, fmt.Sprintf("start feed of the bot sign-in package adopted (%d bytes, signed by the panel): "+
		"the full feed comes with the next request to the device feed url", len(body)))
	return m.feedView(saved, true), nil
}

// adoptIdle — новая лента в состоянии (варианты, выбор), пока VPN не подключается и не подключён (подключённый или
// подключающийся применяет её сам: applyFeed, apply.go). Лента не разбирается — строка журнала, состояние прежнее.
func (m *Machine) adoptIdle(body []byte) {
	if st := m.Status().State; st != StateDisconnected && st != StateFailed {
		return
	}
	v, err := inspect(body)
	if err != nil {
		m.log.Log(engine.LevelWarn, "feed refresh: the new feed is not readable by the service: "+redact.Line(err.Error()))
		return
	}
	m.mu.Lock()
	m.feed, m.view = body, v
	m.mu.Unlock()
	m.set(func(s *Status) {
		s.Variants, s.PlacePinned, s.ProtocolPinned = v.variants, v.placePinned, v.protocolPinned
	})
}
