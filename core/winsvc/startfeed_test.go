package winsvc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kfkmv/android-vpn-client/core/service"
)

// testFeedKey — ключ панели тестов (ровно так подписывает VPN-system internal/appbootstrap: та же схема сообщения
// сверяется вектором в TestStartFeedVector).
var testFeedKey = ed25519.NewKeyFromSeed([]byte("tayra-start-feed-test-seed-32byt"))

var testFeedKeys = StartFeedKeys{testFeedKey.Public().(ed25519.PublicKey)}

func signStartFeed(key ed25519.PrivateKey, feedURL string, expires int64, feed []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, StartFeedMessage(feedURL, expires, feed)))
}

// TestStartFeedKeys — ключи сборки: пусто — выключено (строка журнала об этом), неверный — ошибка, два — через запятую.
func TestStartFeedKeys(t *testing.T) {
	k, err := ParseStartFeedKeys("")
	if err != nil || len(k) != 0 || !strings.Contains(k.LogLine(), "off in this build (START_FEED_PUBKEYS not set)") {
		t.Fatalf("empty: %v %v %q", k, err, k.LogLine())
	}
	if _, err := ParseStartFeedKeys("AAAA"); err == nil {
		t.Fatal("short key accepted")
	}
	pub := base64.StdEncoding.EncodeToString(testFeedKeys[0])
	k, err = ParseStartFeedKeys(pub + ", " + pub)
	if err != nil || len(k) != 2 || !strings.Contains(k.LogLine(), StartFeedKeyID(testFeedKeys[0])) {
		t.Fatalf("two keys: %v %v", k, err)
	}
}

// TestStartFeedVector — сообщение подписи совпадает с панелью (VPN-system internal/appbootstrap, TestFeedSignature):
// тот же ключ, адрес, срок и лента дают ту же подпись.
func TestStartFeedVector(t *testing.T) {
	msg := StartFeedMessage("https://panel.example/sub/tok?format=native-v1", 1793000000, []byte(`{"v":1}`))
	want := "tayra-start-feed-v1\nhttps://panel.example/sub/tok?format=native-v1\n1793000000\n{\"v\":1}"
	if string(msg) != want {
		t.Fatalf("message %q", msg)
	}
	if got := signStartFeed(testFeedKey, "https://panel.example/sub/tok?format=native-v1", 1793000000, []byte(`{"v":1}`)); got != startFeedVectorSig {
		t.Fatalf("signature %s, want %s (update both repositories together)", got, startFeedVectorSig)
	}
}

// startFeedVectorSig — подпись вектора TestStartFeedVector (Ed25519 детерминирован).
const startFeedVectorSig = "tnxXT7m4tATRsTRMrEMElf91pDAmsNzLOwwDg-p-_o1XWzT2lhxFMVD7nQpZngqfm1htsGfAS9dNyoGcB19RDw"

// TestFeedStart — feed.start: только владельцу, только с подписью панели для адреса ленты этого устройства и до срока;
// принятая лента — своя лента службы (feed.state, варианты, feed_rev), отказы — с кодом и строкой журнала.
func TestFeedStart(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	a, b := r.client(Caller{User: userOwner, Session: 1}), r.client(Caller{User: userOther, Session: 2})
	feed := sampleFeed(t)
	url := "https://panel.example/sub/secret?format=native-v1"
	exp := time.Now().Add(10 * time.Minute).Unix()
	params := func(f []byte, u string, e int64) FeedStartParams {
		return FeedStartParams{Feed: base64.StdEncoding.EncodeToString(f), Expires: e, Sig: signStartFeed(testFeedKey, u, e, f)}
	}
	if resp := a.call(MethodFeedStart, params(feed, url, exp)); resp.Error == nil || resp.Error.Code != service.CodeFeedSourceMissing {
		t.Fatalf("feed.start before device.set: %+v", resp.Error)
	}
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: url}); resp.Error != nil {
		t.Fatalf("device.set: %+v", resp.Error)
	}
	other := ed25519.NewKeyFromSeed([]byte("another-key-not-of-the-panel-32b"))
	forged := FeedStartParams{Feed: base64.StdEncoding.EncodeToString(feed), Expires: exp, Sig: signStartFeed(other, url, exp, feed)}
	changed := append([]byte(nil), feed...)
	changed[len(changed)-2] = ' '
	for name, c := range map[string]struct {
		p    FeedStartParams
		code string
	}{
		"foreign key":    {forged, CodeStartFeedSignature},
		"other device":   {params(feed, "https://panel.example/sub/other?format=native-v1", exp), CodeStartFeedSignature},
		"changed feed":   {FeedStartParams{Feed: base64.StdEncoding.EncodeToString(changed), Expires: exp, Sig: params(feed, url, exp).Sig}, CodeStartFeedSignature},
		"other expiry":   {FeedStartParams{Feed: params(feed, url, exp).Feed, Expires: exp + 60, Sig: params(feed, url, exp).Sig}, CodeStartFeedSignature},
		"expired":        {params(feed, url, time.Now().Add(-time.Minute).Unix()), CodeStartFeedExpired},
		"no signature":   {FeedStartParams{Feed: params(feed, url, exp).Feed, Expires: exp}, CodeStartFeedInvalid},
		"not base64":     {FeedStartParams{Feed: "%%%", Expires: exp, Sig: params(feed, url, exp).Sig}, CodeStartFeedInvalid},
		"without expiry": {FeedStartParams{Feed: params(feed, url, exp).Feed, Sig: params(feed, url, exp).Sig}, CodeStartFeedInvalid},
	} {
		if resp := a.call(MethodFeedStart, c.p); resp.Error == nil || resp.Error.Code != c.code {
			t.Errorf("%s: %+v, want %s", name, resp.Error, c.code)
		}
	}
	if st := r.m.Feed(); st.Body != nil {
		t.Fatal("a refused start feed is saved")
	}
	if resp := b.call(MethodFeedStart, params(feed, url, exp)); resp.Error == nil || resp.Error.Code != CodeNotOwner {
		t.Fatalf("feed.start by the other user: %+v", resp.Error)
	}
	resp := a.call(MethodFeedStart, params(feed, url, exp))
	var fv service.FeedView
	if resp.Error != nil || json.Unmarshal(resp.Result, &fv) != nil || len(fv.Body) == 0 || fv.ETag != "" {
		t.Fatalf("feed.start: %s %+v", resp.Result, resp.Error)
	}
	st := statusOf(t, a.call(MethodStatus, nil))
	if st.FeedRev != 1 || len(st.Variants) == 0 {
		t.Fatalf("status after the start feed: rev %d, %d variants", st.FeedRev, len(st.Variants))
	}
	text := r.log.text()
	if !strings.Contains(text, "start feed of the bot sign-in package adopted") || !strings.Contains(text, StartFeedKeyID(testFeedKeys[0])) ||
		!strings.Contains(text, "feed.start refused: start_feed_signature_invalid") {
		t.Errorf("log: %s", text)
	}
	if strings.Contains(text, "secret") {
		t.Errorf("the log has the feed url: %s", text)
	}
}

// TestFeedStartSizeLimit — стартовая лента ровно MaxStartFeedBytes принимается. Больше — start_feed_invalid, лента не
// урезается и не сохраняется: base64 длиннее, чем у ленты предела (1 398 104 знака), — отказ до декодирования; base64 той
// же длины (лента на 1–2 байта больше: «=» в конце меньше) — после декодирования, по настоящей длине ленты.
func TestFeedStartSizeLimit(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	a := r.client(Caller{User: userOwner, Session: 1})
	url := "https://panel.example/sub/secret?format=native-v1"
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: url}); resp.Error != nil {
		t.Fatalf("device.set: %+v", resp.Error)
	}
	exp := time.Now().Add(10 * time.Minute).Unix()
	// Образец ленты с пробелами в конце (JSON их допускает) до нужной длины.
	padded := func(n int) []byte {
		f := sampleFeed(t)
		return append(f, bytes.Repeat([]byte(" "), n-len(f))...)
	}
	params := func(f []byte) FeedStartParams {
		return FeedStartParams{Feed: base64.StdEncoding.EncodeToString(f), Expires: exp, Sig: signStartFeed(testFeedKey, url, exp, f)}
	}
	limit64 := base64.StdEncoding.EncodedLen(MaxStartFeedBytes)
	for _, c := range []struct {
		n    int
		b64  int
		want string
	}{
		{MaxStartFeedBytes + 1, limit64, "the start feed is 1048577 bytes, limit 1048576"},
		{MaxStartFeedBytes + 2, limit64, "the start feed is 1048578 bytes, limit 1048576"},
		{MaxStartFeedBytes + 3, limit64 + 4, "the start feed in base64 is 1398108 bytes: longer than 1398104"},
	} {
		p := params(padded(c.n))
		if len(p.Feed) != c.b64 {
			t.Fatalf("feed of %d bytes: base64 of %d, want %d", c.n, len(p.Feed), c.b64)
		}
		if resp := a.call(MethodFeedStart, p); resp.Error == nil || resp.Error.Code != CodeStartFeedInvalid ||
			!strings.Contains(resp.Error.Message, c.want) {
			t.Errorf("feed of %d bytes: %+v, want %q", c.n, resp.Error, c.want)
		}
	}
	if st := r.m.Feed(); st.Body != nil {
		t.Fatal("an oversized start feed is saved")
	}
	resp := a.call(MethodFeedStart, params(padded(MaxStartFeedBytes)))
	var fv service.FeedView
	if resp.Error != nil || json.Unmarshal(resp.Result, &fv) != nil || len(fv.Body) != MaxStartFeedBytes {
		t.Fatalf("feed.start at the limit: %d bytes, %+v", len(fv.Body), resp.Error)
	}
	if text := r.log.text(); !strings.Contains(text, "feed.start refused: start_feed_invalid: the start feed in base64 is") {
		t.Errorf("log: %s", text)
	}
}

// TestFeedStartOff — сборка без ключей панели: start_feed_off, лента не сохраняется.
func TestFeedStartOff(t *testing.T) {
	s, l := newTestServer(t)
	store := &service.MemStore{}
	m := service.New(service.Defaults(), l, store, service.Fetcher{}, methodsRunner{}, nil)
	registerMethods(s, methodDeps{machine: m, keys: service.NewWGKeys(store, l), owner: s.access.(*Owner),
		ids: NewDeviceIDs(store, l, func() (string, error) { return "", nil }), logs: fakeLogs{}, store: store, log: l})
	go m.Run()
	t.Cleanup(m.Close)
	c, _ := serveCmd(t, s, accept)
	c.hello()
	feed := sampleFeed(t)
	p := FeedStartParams{Feed: base64.StdEncoding.EncodeToString(feed), Expires: time.Now().Add(time.Minute).Unix(),
		Sig: signStartFeed(testFeedKey, "https://panel.example/x", 1, feed)}
	if resp := c.call(MethodFeedStart, p); resp.Error == nil || resp.Error.Code != CodeStartFeedOff {
		t.Fatalf("feed.start without keys: %+v", resp.Error)
	}
}

// TestLogRetentionMethod — log.retention: только владельцу; срок — в state\log_retention (переживает перезапуск
// службы, LoadLogRetention), неверный — ipc_frame_invalid; без записи — значение по умолчанию с причиной.
func TestLogRetentionMethod(t *testing.T) {
	r := newOwnerRig(t, feedOnce{})
	if got := LoadLogRetention(r.store); got.Days != DefaultLogRetentionDays || got.From != "no setting yet, the default" {
		t.Fatalf("no record: %+v", got)
	}
	a, b := r.client(Caller{User: userOwner, Session: 1}), r.client(Caller{User: userOther, Session: 2})
	if resp := a.call(MethodDeviceSet, DeviceSetParams{FeedURL: "https://panel.example/sub/secret/native"}); resp.Error != nil {
		t.Fatalf("device.set: %+v", resp.Error)
	}
	if resp := a.call(MethodLogRetention, LogRetentionParams{Days: 5}); resp.Error == nil || resp.Error.Code != CodeFrameInvalid {
		t.Fatalf("5 days: %+v", resp.Error)
	}
	if resp := b.call(MethodLogRetention, LogRetentionParams{Days: 7}); resp.Error == nil || resp.Error.Code != CodeNotOwner {
		t.Fatalf("other user: %+v", resp.Error)
	}
	resp := a.call(MethodLogRetention, LogRetentionParams{Days: 14})
	var res LogRetentionResult
	if resp.Error != nil || json.Unmarshal(resp.Result, &res) != nil {
		t.Fatalf("log.retention: %s %+v", resp.Result, resp.Error)
	}
	if got := LoadLogRetention(r.store); got.Days != 14 || got.From != "the saved setting" {
		t.Fatalf("saved: %+v", got)
	}
	if err := r.store.Save(StoreLogRetention, []byte(`{"days":2}`)); err != nil {
		t.Fatal(err)
	}
	if got := LoadLogRetention(r.store); got.Days != DefaultLogRetentionDays || !strings.Contains(got.From, "damaged") {
		t.Fatalf("damaged: %+v", got)
	}
}
