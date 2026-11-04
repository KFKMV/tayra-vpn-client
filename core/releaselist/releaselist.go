// Package releaselist — подписанный список версий приложения Windows (VPN-system docs/16, «Выпуск Windows и список
// версий Windows»; формат и правила — VPN-system internal/release, подписывает CI клиента командой releasesign
// --platform windows). Его проверяет служба TayraVpn перед тем, как скачать и запустить установщик (docs/08,
// «Обновление»): подпись Ed25519 ключами своей сборки, платформа и приложение, срок, откат номера списка, поля выпуска.
//
// Кросс-платформенный пакет без вызовов ОС: тесты — на Linux, на векторах, подписанных releasesign (testdata).
package releaselist

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Постоянные формата (VPN-system internal/release — те же значения).
const (
	Format         = "tayra-release-list-v1"
	SignatureAlg   = "ed25519"
	Platform       = "windows"
	Package        = "com.tayravpn.windows"
	DownloadOrigin = "https://dl.tayravpn.com"
	// Dir — путь списка и установщиков на DownloadOrigin и на резервном хранилище: /windows/.
	Dir = "/windows/"
	// ListPath — путь списка от корня источника.
	ListPath = "windows/versions.json"
)

// Каналы обновлений — значения локальной настройки update_channel приложения.
const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

// Подпись установщика (поле authenticode): signed — подписан OV-сертификатом, signing_cert_sha256 — его SHA-256;
// unsigned — без подписи (только канал beta, решение владельца 03.11.2026).
const (
	AuthenticodeSigned   = "signed"
	AuthenticodeUnsigned = "unsigned"
)

// Коды отказа списка (docs/05-errors.md, «Обновления»): те же, что у приложения Android (app/lib/src/update), их видит
// интерфейс Windows.
const (
	CodeListInvalid          = "update_list_invalid"
	CodeListSignatureInvalid = "update_list_signature_invalid"
	CodeListWrongApp         = "update_list_wrong_app"
	CodeListExpired          = "update_list_expired"
	CodeListRollback         = "update_list_rollback"
)

// Error — отказ списка с постоянным кодом; Message — причина для журнала службы.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Entry — выпуск канала: установщик tayra-setup-….exe.
type Entry struct {
	Version           string            `json:"version"`
	VersionCode       int64             `json:"version_code"`
	Published         string            `json:"published"`
	URL               string            `json:"url"`
	SizeBytes         int64             `json:"size_bytes"`
	SHA256            string            `json:"sha256"`
	SigningCertSHA256 string            `json:"signing_cert_sha256,omitempty"`
	Authenticode      string            `json:"authenticode"`
	Notes             map[string]string `json:"notes,omitempty"`
}

// List — принятый список.
type List struct {
	Sequence  int64
	SignedAt  time.Time
	ExpiresAt time.Time
	Stable    *Entry
	Beta      *Entry
	// KeyID — ключ, чья подпись принята (для журнала).
	KeyID string
}

// For — выпуск для канала настройки: stable — выпуск stable; beta — тот из двух каналов, у кого version_code больше
// (бета-канал получает и стабильный выпуск, если он новее; то же правило у приложения Android). Незнакомый канал —
// ошибка.
func (l List) For(channel string) (*Entry, error) {
	switch channel {
	case ChannelStable:
		return l.Stable, nil
	case ChannelBeta:
		if l.Beta == nil || (l.Stable != nil && l.Stable.VersionCode > l.Beta.VersionCode) {
			return l.Stable, nil
		}
		return l.Beta, nil
	}
	return nil, fmt.Errorf("update channel %q: expected %s or %s", channel, ChannelStable, ChannelBeta)
}

// KeyID — первые 8 байт SHA-256 открытого ключа, hex (release.KeyID).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ParsePublicKeys — ключи списка из сборки (RELEASE_LIST_PUBKEYS: base64 32 байт через запятую). Пусто — nil (обновления
// в этой сборке выключены, это решает и пишет в журнал вызывающий); неверный ключ — ошибка.
func ParsePublicKeys(csv string) ([]ed25519.PublicKey, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	var out []ed25519.PublicKey
	for _, s := range strings.Split(csv, ",") {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("release list key %q: expected base64 of %d bytes (releasesign pubkey)", s, ed25519.PublicKeySize)
		}
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

var (
	versionRe   = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	dateRe      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	hex64Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	notesLangRe = regexp.MustCompile(`^[a-z]{2}$`)
	// fileNameRe — имя установщика в адресе: без каталогов и «..» (оно же — имя файла в папке загрузки службы).
	fileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.exe$`)
)

// MaxNotesRunes — предел заметок одного языка (release.MaxNotesRunes).
const MaxNotesRunes = 2000

// FileName — имя установщика из адреса выпуска (последняя часть пути /windows/<имя>.exe).
func (e Entry) FileName() string {
	return strings.TrimPrefix(e.URL, DownloadOrigin+Dir)
}

// Validate — правила выпуска Windows (release.Entry.ValidateFor(windows)); ошибка называет поле.
func (e Entry) Validate() error {
	switch {
	case !versionRe.MatchString(e.Version):
		return fmt.Errorf("version %q: expected 1.2.3", e.Version)
	case e.VersionCode <= 0:
		return fmt.Errorf("version_code %d: expected a positive integer", e.VersionCode)
	case !dateRe.MatchString(e.Published):
		return fmt.Errorf("published %q: expected YYYY-MM-DD", e.Published)
	case !strings.HasPrefix(e.URL, DownloadOrigin+Dir) || !fileNameRe.MatchString(e.FileName()):
		return fmt.Errorf("url %q: expected %s%s<name>.exe", e.URL, DownloadOrigin, Dir)
	case e.SizeBytes <= 0:
		return fmt.Errorf("size_bytes %d: expected a positive integer", e.SizeBytes)
	case !hex64Re.MatchString(e.SHA256):
		return fmt.Errorf("sha256 %q: expected 64 lowercase hex digits", e.SHA256)
	}
	if _, err := time.Parse(time.DateOnly, e.Published); err != nil {
		return fmt.Errorf("published %q: %w", e.Published, err)
	}
	switch e.Authenticode {
	case AuthenticodeSigned:
		if !hex64Re.MatchString(e.SigningCertSHA256) {
			return fmt.Errorf("signing_cert_sha256 %q: a signed installer needs 64 lowercase hex digits", e.SigningCertSHA256)
		}
	case AuthenticodeUnsigned:
		if e.SigningCertSHA256 != "" {
			return errors.New("signing_cert_sha256: an unsigned installer has no signing certificate")
		}
	default:
		return fmt.Errorf("authenticode %q: expected %s or %s", e.Authenticode, AuthenticodeSigned, AuthenticodeUnsigned)
	}
	return validateNotes(e.Notes)
}

func validateNotes(n map[string]string) error {
	if n == nil {
		return nil
	}
	if len(n) == 0 || (n["en"] == "" && n["ru"] == "") {
		return errors.New("notes: empty or neither en nor ru")
	}
	for _, lang := range slices.Sorted(maps.Keys(n)) {
		text := n[lang]
		switch {
		case !notesLangRe.MatchString(lang):
			return fmt.Errorf("notes.%s: expected a two-letter lowercase language code", lang)
		case !utf8.ValidString(text) || strings.TrimSpace(text) != text || text == "":
			return fmt.Errorf("notes.%s: empty, not UTF-8 or with whitespace at the ends", lang)
		case utf8.RuneCountInString(text) > MaxNotesRunes:
			return fmt.Errorf("notes.%s: more than %d characters", lang, MaxNotesRunes)
		}
		for _, r := range text {
			if r != '\n' && (unicode.IsControl(r) || r == ' ' || r == ' ') {
				return fmt.Errorf("notes.%s: control character %U", lang, r)
			}
		}
	}
	return nil
}

type envelope struct {
	Payload    string `json:"payload"`
	Signatures []struct {
		KeyID string `json:"key_id"`
		Alg   string `json:"alg"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

type payload struct {
	Format    string    `json:"format"`
	Platform  string    `json:"platform"`
	Package   string    `json:"package"`
	Sequence  int64     `json:"sequence"`
	SignedAt  time.Time `json:"signed_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Channels  struct {
		Stable *Entry `json:"stable"`
		Beta   *Entry `json:"beta"`
	} `json:"channels"`
}

// knownFields — поля payload и выпуска, которые знает эта сборка. Незнакомое поле не отвергает список (иначе
// расширение формата отрезало бы установленные службы от обновлений; то же правило у приложения Android), а
// передаётся в note — строка журнала службы.
var (
	knownPayload = []string{"format", "platform", "package", "sequence", "signed_at", "expires_at", "channels"}
	knownEntry   = []string{"version", "version_code", "published", "url", "size_bytes", "sha256", "signing_cert_sha256",
		"authenticode", "notes"}
)

// Verify — List из файла списка: хотя бы одна подпись ключом из trusted верна (подписи незнакомыми ключами
// пропускаются — смена ключа; неверная подпись известным ключом — отказ), payload — список Windows для Package с
// верными выпусками, срок не истёк к now, номер не меньше minSequence (0 — список ещё не принимался). Незнакомые поля —
// note (строка журнала), не отказ. Отказ — *Error с кодом.
func Verify(file []byte, trusted []ed25519.PublicKey, now time.Time, minSequence int64, note func(string)) (List, error) {
	if len(trusted) == 0 {
		return List{}, fail(CodeListSignatureInvalid, "no trusted keys in this build")
	}
	var env envelope
	if err := json.Unmarshal(file, &env); err != nil {
		return List{}, fail(CodeListInvalid, "version list file: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || env.Payload == "" {
		return List{}, fail(CodeListInvalid, "payload is not base64")
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range trusted {
		keys[KeyID(k)] = k
	}
	msg := append([]byte(Format+"\n"), raw...)
	keyID := ""
	for _, s := range env.Signatures {
		k, known := keys[s.KeyID]
		if !known {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if s.Alg != SignatureAlg || err != nil || !ed25519.Verify(k, msg, sig) {
			return List{}, fail(CodeListSignatureInvalid, "the signature by key %s does not verify", s.KeyID)
		}
		keyID = s.KeyID
	}
	if keyID == "" {
		return List{}, fail(CodeListSignatureInvalid, "no valid signature by a trusted key")
	}
	if err := noteUnknown(raw, note); err != nil {
		return List{}, err
	}
	var p payload
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&p); err != nil {
		return List{}, fail(CodeListInvalid, "payload: %v", err)
	}
	switch {
	case p.Format != Format:
		return List{}, fail(CodeListInvalid, "format %q", p.Format)
	case p.Platform != Platform || p.Package != Package:
		return List{}, fail(CodeListWrongApp, "platform %q package %q, expected %s %s", p.Platform, p.Package, Platform, Package)
	case p.Sequence <= 0 || p.SignedAt.IsZero() || p.ExpiresAt.IsZero() || !p.ExpiresAt.After(p.SignedAt):
		return List{}, fail(CodeListInvalid, "sequence, signed_at or expires_at")
	case p.Channels.Stable == nil && p.Channels.Beta == nil:
		return List{}, fail(CodeListInvalid, "channels: both stable and beta are empty")
	}
	for name, e := range map[string]*Entry{ChannelStable: p.Channels.Stable, ChannelBeta: p.Channels.Beta} {
		if e == nil {
			continue
		}
		if err := e.Validate(); err != nil {
			return List{}, fail(CodeListInvalid, "channels.%s: %v", name, err)
		}
	}
	if s := p.Channels.Stable; s != nil && s.Authenticode != AuthenticodeSigned {
		return List{}, fail(CodeListInvalid, "channels.stable: an unsigned installer in the stable channel")
	}
	if !now.Before(p.ExpiresAt) {
		return List{}, fail(CodeListExpired, "expired at %s (now %s)", p.ExpiresAt.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if p.Sequence < minSequence {
		return List{}, fail(CodeListRollback, "sequence %d < %d already accepted", p.Sequence, minSequence)
	}
	return List{Sequence: p.Sequence, SignedAt: p.SignedAt, ExpiresAt: p.ExpiresAt, Stable: p.Channels.Stable,
		Beta: p.Channels.Beta, KeyID: keyID}, nil
}

// noteUnknown — незнакомые поля payload и выпусков — строкой в note.
func noteUnknown(raw []byte, note func(string)) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return fail(CodeListInvalid, "payload: %v", err)
	}
	report := func(where string, m map[string]json.RawMessage, known []string) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if !slices.Contains(known, k) && note != nil {
				note(fmt.Sprintf("version list: unknown field %s%s is ignored", where, k))
			}
		}
	}
	report("payload.", top, knownPayload)
	var ch map[string]json.RawMessage
	if c, ok := top["channels"]; ok && json.Unmarshal(c, &ch) == nil {
		report("payload.channels.", ch, []string{ChannelStable, ChannelBeta})
		for _, name := range []string{ChannelStable, ChannelBeta} {
			var e map[string]json.RawMessage
			if raw, ok := ch[name]; ok && json.Unmarshal(raw, &e) == nil {
				report("payload.channels."+name+".", e, knownEntry)
			}
		}
	}
	return nil
}
