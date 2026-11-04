package releaselist

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Векторы testdata подписаны releasesign из VPN-system (--platform windows) тестовым ключом; закрытый ключ не сохранён,
// открытый — testPubKey. Срок — 10 лет (--valid-for 87600h), время тесты передают сами.
//   - windows-beta.json — список 1: beta 0.9.3 (34), authenticode unsigned, заметки ru и en;
//   - windows-both.json — список 2: тот же beta и stable 0.9.4 (35), authenticode signed;
//   - android.json — список Android тем же ключом: служба Windows его не принимает.
const testPubKey = "fQ1XV/HRfckxF5Q0EXtBv+tF2DLOVED+YmXGMv+MVjc="

var vectorNow = time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)

func keys(t *testing.T) []ed25519.PublicKey {
	t.Helper()
	k, err := ParsePublicKeys(testPubKey)
	if err != nil || len(k) != 1 {
		t.Fatalf("ParsePublicKeys: %v %v", k, err)
	}
	return k
}

func vector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestVerifyVectors(t *testing.T) {
	l, err := Verify(vector(t, "windows-beta.json"), keys(t), vectorNow, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Sequence != 1 || l.Stable != nil || l.Beta == nil || l.Beta.VersionCode != 34 || l.Beta.Authenticode != AuthenticodeUnsigned ||
		l.Beta.Notes["ru"] != "Первая бета Windows.\nВторая строка." || l.Beta.FileName() != "tayra-setup-0.9.3-34-unsigned.exe" ||
		l.KeyID != "37168ba2d1daf048" {
		t.Fatalf("beta list: %+v %+v", l, l.Beta)
	}
	if e, err := l.For(ChannelStable); err != nil || e != nil {
		t.Errorf("stable of the beta list: %v %v", e, err)
	}
	both, err := Verify(vector(t, "windows-both.json"), keys(t), vectorNow, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if both.Stable == nil || both.Stable.Authenticode != AuthenticodeSigned || len(both.Stable.SigningCertSHA256) != 64 {
		t.Fatalf("stable: %+v", both.Stable)
	}
	// Бета-канал получает стабильный выпуск, если он новее.
	if e, err := both.For(ChannelBeta); err != nil || e.VersionCode != 35 {
		t.Errorf("beta channel: %+v %v", e, err)
	}
	if _, err := both.For("nightly"); err == nil {
		t.Error("unknown channel: want an error")
	}
	for name, c := range map[string]struct {
		file    []byte
		keys    []ed25519.PublicKey
		now     time.Time
		min     int64
		wantErr string
	}{
		"android list":    {vector(t, "android.json"), keys(t), vectorNow, 0, CodeListWrongApp},
		"rollback":        {vector(t, "windows-beta.json"), keys(t), vectorNow, 2, CodeListRollback},
		"expired":         {vector(t, "windows-beta.json"), keys(t), vectorNow.AddDate(11, 0, 0), 0, CodeListExpired},
		"foreign key":     {vector(t, "windows-beta.json"), otherKeys(t), vectorNow, 0, CodeListSignatureInvalid},
		"no keys":         {vector(t, "windows-beta.json"), nil, vectorNow, 0, CodeListSignatureInvalid},
		"not json":        {[]byte("<html>"), keys(t), vectorNow, 0, CodeListInvalid},
		"tampered":        {tamper(t, vector(t, "windows-beta.json")), keys(t), vectorNow, 0, CodeListSignatureInvalid},
		"empty signature": {bytes.Replace(vector(t, "windows-beta.json"), []byte(`"sig": "`), []byte(`"sig": "x`), 1), keys(t), vectorNow, 0, CodeListSignatureInvalid},
	} {
		if _, err := Verify(c.file, c.keys, c.now, c.min, nil); code(err) != c.wantErr {
			t.Errorf("%s: %v, want %s", name, err, c.wantErr)
		}
	}
}

func otherKeys(t *testing.T) []ed25519.PublicKey {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return []ed25519.PublicKey{pub}
}

// tamper — другая сумма установщика в payload с прежней подписью.
func tamper(t *testing.T, file []byte) []byte {
	var env map[string]any
	if err := json.Unmarshal(file, &env); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(env["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "16fededb", "26fededb", 1)))
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Свой ключ теста: незнакомые поля — строка журнала, не отказ; unsigned в stable, путь не /windows/, .apk — отказ.
func TestVerifyRules(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	beta := map[string]any{"version": "0.9.3", "version_code": 34, "published": "2026-11-03",
		"url": "https://dl.tayravpn.com/windows/tayra-setup-0.9.3-34-unsigned.exe", "size_bytes": 18,
		"sha256": strings.Repeat("ab", 32), "authenticode": "unsigned"}
	sign := func(mod func(p map[string]any)) []byte {
		e := map[string]any{}
		for k, v := range beta {
			e[k] = v
		}
		p := map[string]any{"format": Format, "platform": Platform, "package": Package, "sequence": 3,
			"signed_at": "2026-11-03T00:00:00Z", "expires_at": "2027-02-01T00:00:00Z",
			"channels": map[string]any{"stable": nil, "beta": e}}
		mod(p)
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(key, append([]byte(Format+"\n"), raw...))
		out, err := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(raw),
			"signatures": []map[string]string{{"key_id": KeyID(pub), "alg": "ed25519", "sig": base64.StdEncoding.EncodeToString(sig)}}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	trusted := []ed25519.PublicKey{pub}
	var notes []string
	if _, err := Verify(sign(func(p map[string]any) {
		p["mirror_hint"] = "x"
		p["channels"].(map[string]any)["beta"].(map[string]any)["arch"] = "x64"
	}), trusted, vectorNow, 0, func(s string) { notes = append(notes, s) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(notes, "|") != "version list: unknown field payload.mirror_hint is ignored|version list: unknown field payload.channels.beta.arch is ignored" {
		t.Errorf("notes: %q", notes)
	}
	entry := func(k string, v any) func(p map[string]any) {
		return func(p map[string]any) { p["channels"].(map[string]any)["beta"].(map[string]any)[k] = v }
	}
	for name, mod := range map[string]func(map[string]any){
		"unsigned stable": func(p map[string]any) {
			ch := p["channels"].(map[string]any)
			ch["stable"], ch["beta"] = ch["beta"], nil
		},
		"android path":        entry("url", "https://dl.tayravpn.com/android/tayra-setup.exe"),
		"apk":                 entry("url", "https://dl.tayravpn.com/windows/tayra.apk"),
		"subfolder":           entry("url", "https://dl.tayravpn.com/windows/x/../tayra.exe"),
		"no authenticode":     entry("authenticode", ""),
		"signed without cert": entry("authenticode", "signed"),
		"unsigned with cert":  entry("signing_cert_sha256", strings.Repeat("cd", 32)),
		"upper hex":           entry("sha256", strings.Repeat("AB", 32)),
		"tab in notes":        entry("notes", map[string]string{"ru": "a\tb"}),
		"no channels":         func(p map[string]any) { p["channels"] = map[string]any{"stable": nil, "beta": nil} },
	} {
		if _, err := Verify(sign(mod), trusted, vectorNow, 0, nil); code(err) != CodeListInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Verify(sign(func(p map[string]any) { p["package"] = "com.tayravpn.app" }), trusted, vectorNow, 0, nil); code(err) != CodeListWrongApp {
		t.Errorf("android package: %v", err)
	}
	if _, err := ParsePublicKeys("abc"); err == nil {
		t.Error("bad key: want an error")
	}
	if k, err := ParsePublicKeys(" "); err != nil || k != nil {
		t.Errorf("empty keys: %v %v", k, err)
	}
}
