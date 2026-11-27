package winsvc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Стартовая лента из упаковки входа через Telegram-бота без доступа к панели (решение владельца 01.11.2026, «как в
// Android»; docs/08, «Вход на Windows»; VPN-system internal/appbootstrap, APP_BOOTSTRAP_FEED_KEY).
//
// Правило службы — «конфиг берётся из ленты по адресу устройства, от интерфейса не принимается». Единственное
// исключение — стартовая лента упаковки, и только с подписью панели: панель подписывает её закрытым ключом Ed25519
// (только в .env панели), служба проверяет подпись открытым ключом, вписанным в её сборку (StartFeedPubKeys), сама —
// интерфейс подпись не проверяет и подделать не может. Подпись связывает ленту с адресом ленты устройства, который у
// службы уже есть (device.set), и со сроком упаковки:
//
//	сообщение = StartFeedFormat "\n" адрес ленты устройства "\n" срок (секунды Unix, десятичные) "\n" байты ленты
//
// Лента другого устройства, изменённая лента, лента после срока или без подписи — отказ с кодом; ключей в сборке нет —
// функция выключена (start_feed_off, строка журнала при запуске): интерфейс тогда входит без стартовой ленты, а служба
// запрашивает ленту по адресу устройства сама.

// StartFeedPubKeys — открытые ключи Ed25519 подписи стартовой ленты: base64 32 байт через запятую (на время смены ключа
// — два), ставится при сборке: -ldflags "-X github.com/kfkmv/android-vpn-client/core/winsvc.StartFeedPubKeys=<ключи>"
// (windows.yml — из переменной репозитория START_FEED_PUBKEYS). Пусто — функция выключена, это строка журнала при
// каждом запуске.
var StartFeedPubKeys = ""

// StartFeedFormat — приставка подписанного сообщения: подпись этим ключом другого документа за ленту не выдать.
const StartFeedFormat = "tayra-start-feed-v1"

// Коды отказа feed.start (docs/05-errors.md, «Служба Windows»).
const (
	// CodeStartFeedOff — в сборке службы нет открытого ключа панели: стартовая лента не принимается.
	CodeStartFeedOff = "start_feed_off"
	// CodeStartFeedInvalid — параметры не того вида: лента не base64, пустая или больше MaxStartFeedBytes, подписи нет
	// или она не 64 байта, срока нет.
	CodeStartFeedInvalid = "start_feed_invalid"
	// CodeStartFeedSignature — подпись не сходится ни с одним ключом сборки: лента не от панели, изменена или выдана
	// другому устройству.
	CodeStartFeedSignature = "start_feed_signature_invalid"
	// CodeStartFeedExpired — срок упаковки прошёл.
	CodeStartFeedExpired = "start_feed_expired"
)

// FeedStartParams — параметры feed.start: лента как есть (base64), срок упаковки и подпись панели.
type FeedStartParams struct {
	// Feed — байты ленты native-v1 из упаковки (base64): подписаны именно они.
	Feed string `json:"feed"`
	// Expires — срок упаковки, секунды Unix (expires_at упаковки).
	Expires int64 `json:"expires"`
	// Sig — подпись Ed25519 (base64url без «=»).
	Sig string `json:"sig"`
}

// StartFeedKeys — открытые ключи сборки.
type StartFeedKeys []ed25519.PublicKey

// ParseStartFeedKeys — ключи из StartFeedPubKeys; пусто — нет ключей (функция выключена). Неверный ключ — ошибка.
func ParseStartFeedKeys(s string) (StartFeedKeys, error) {
	var keys StartFeedKeys
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("start feed public key %q: expected base64 of %d bytes", part, ed25519.PublicKeySize)
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}

// StartFeedKeyID — короткое имя ключа для журнала: первые 8 байт SHA-256, hex (как key_id списка версий).
func StartFeedKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// LogLine — строка журнала при запуске: ключи или «выключено».
func (k StartFeedKeys) LogLine() string {
	if len(k) == 0 {
		return "start feed of the bot sign-in package: off in this build (START_FEED_PUBKEYS not set): " +
			"feed.start answers start_feed_off, the service fetches the feed by the device url itself"
	}
	ids := make([]string, len(k))
	for i, pub := range k {
		ids[i] = StartFeedKeyID(pub)
	}
	return "start feed of the bot sign-in package: accepted only with a panel signature, keys " + strings.Join(ids, ",")
}

// StartFeedMessage — подписываемое сообщение (см. начало файла).
func StartFeedMessage(feedURL string, expires int64, feed []byte) []byte {
	head := StartFeedFormat + "\n" + feedURL + "\n" + strconv.FormatInt(expires, 10) + "\n"
	return append([]byte(head), feed...)
}

// adoptStartFeed — feed.start: проверка параметров, срока и подписи (для адреса ленты устройства у службы), затем
// лента — как своя (service.Machine.AdoptStartFeed). Отказ — с кодом и строкой журнала (без ленты и адреса).
func adoptStartFeed(m *service.Machine, keys StartFeedKeys, p FeedStartParams, now time.Time, log engine.Logger) (any, error) {
	refuse := func(code, format string, args ...any) (any, error) {
		e := errorf(code, format, args...)
		log.Log(engine.LevelWarn, "feed.start refused: "+e.Error())
		return nil, e
	}
	if len(keys) == 0 {
		return refuse(CodeStartFeedOff, "this build has no panel key for the start feed (START_FEED_PUBKEYS)")
	}
	// Длина — до декодирования (base64 длиннее, чем у ленты MaxStartFeedBytes, — память под неё не берётся) и после
	// (у base64 без «=» в конце лента выходит на 1–2 байта длиннее оценки). Ленту не урезаем: отказ с кодом.
	if n := len(p.Feed); n > base64.StdEncoding.EncodedLen(MaxStartFeedBytes) {
		return refuse(CodeStartFeedInvalid, "the start feed in base64 is %d bytes: longer than %d, the base64 of a %d-byte "+
			"feed (the limit)", n, base64.StdEncoding.EncodedLen(MaxStartFeedBytes), MaxStartFeedBytes)
	}
	body, err := base64.StdEncoding.DecodeString(p.Feed)
	if err != nil || len(body) == 0 {
		return refuse(CodeStartFeedInvalid, "the start feed is not base64 or empty")
	}
	if len(body) > MaxStartFeedBytes {
		return refuse(CodeStartFeedInvalid, "the start feed is %d bytes, limit %d", len(body), MaxStartFeedBytes)
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.Sig, "="))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return refuse(CodeStartFeedInvalid, "the signature is not %d bytes of base64url", ed25519.SignatureSize)
	}
	if p.Expires <= 0 {
		return refuse(CodeStartFeedInvalid, "the package expiry is missing")
	}
	if !now.Before(time.Unix(p.Expires, 0)) {
		return refuse(CodeStartFeedExpired, "the package expired at %s", time.Unix(p.Expires, 0).UTC().Format(time.RFC3339))
	}
	var keyID string
	view, err := m.AdoptStartFeed(body, func(feedURL string) error {
		msg := StartFeedMessage(feedURL, p.Expires, body)
		for _, k := range keys {
			if ed25519.Verify(k, msg, sig) {
				keyID = StartFeedKeyID(k)
				return nil
			}
		}
		return errorf(CodeStartFeedSignature, "the signature does not match any panel key of this build for the device feed url")
	})
	if err != nil {
		log.Log(engine.LevelWarn, "feed.start refused: "+redact.Line(err.Error()))
		return nil, err
	}
	log.Log(engine.LevelInfo, "feed.start: the panel signature is checked with key "+keyID)
	return view, nil
}
