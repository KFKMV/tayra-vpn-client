package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestFetcher — лента: 200 с ETag, 304 по If-None-Match, отказ панели — http_<статус>, не лента — response_invalid; в
// тексте ошибок нет адреса ленты (в нём токен).
func TestFetcher(t *testing.T) {
	feed, err := os.ReadFile(filepath.Join("..", "..", "contract", "native-v1", "native-v1-app-awg-peer.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "TayraWindows/test" {
			http.Error(w, "ua", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/sub/secret-token/native":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			w.Write(feed)
		case "/sub/secret-token/junk":
			w.Write([]byte(`{"schema_version": "x"}`))
		default:
			http.Error(w, "down", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	f := Fetcher{Client: srv.Client(), UserAgent: "TayraWindows/test"}
	ctx := context.Background()
	body, etag, err := f.Fetch(ctx, Source{FeedURL: srv.URL + "/sub/secret-token/native"}, "")
	if err != nil || len(body) != len(feed) || etag != `"v1"` {
		t.Fatalf("200: %d bytes, etag %q, %v", len(body), etag, err)
	}
	body, etag, err = f.Fetch(ctx, Source{FeedURL: srv.URL + "/sub/secret-token/native"}, `"v1"`)
	if err != nil || body != nil || etag != `"v1"` {
		t.Fatalf("304: %v %q %v", body, etag, err)
	}
	for path, code := range map[string]string{"/sub/secret-token/down": "http_503", "/sub/secret-token/junk": FeedResponseInvalid} {
		_, _, err := f.Fetch(ctx, Source{FeedURL: srv.URL + path}, "")
		if Code(err) != code || strings.Contains(err.Error(), "secret-token") {
			t.Errorf("%s: %v, want %s without the url", path, err, code)
		}
	}
	_, _, err = Fetcher{Client: &http.Client{}, UserAgent: "x"}.Fetch(ctx, Source{FeedURL: "https://127.0.0.1:1/sub/secret-token/native"}, "")
	if Code(err) != FeedNetwork || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("network: %v", err)
	}
}

// TestWGKeys — пара создаётся один раз и читается снова; rotate — новая; испорченный ключ удаляется и заменяется.
func TestWGKeys(t *testing.T) {
	st, log := &MemStore{}, &memLog{}
	k := NewWGKeys(st, log)
	if k.Private() != "" {
		t.Fatal("private key before creation")
	}
	p1, err := k.Public(false)
	if err != nil {
		t.Fatal(err)
	}
	if p2, _ := k.Public(false); p2 != p1 {
		t.Fatal("public key changed without rotation")
	}
	if p3, _ := k.Public(true); p3 == p1 {
		t.Fatal("rotation kept the key")
	}
	if err := st.Save(StoreWGKey, []byte("broken")); err != nil {
		t.Fatal(err)
	}
	if k.Private() != "" || !log.has("wireguard key is not readable") {
		t.Fatal("broken key is used")
	}
	for _, l := range log.lines {
		if strings.Contains(l, p1) {
			t.Fatalf("key in the log: %s", l)
		}
	}
}

// TestFeedHost — хост и порт адреса ленты для проверки сети мимо туннеля (без пути и токена); адреса нет —
// feed_source_missing.
func TestFeedHost(t *testing.T) {
	h := newHarness(t, false)
	if _, _, err := h.m.FeedHost(); Code(err) != CodeFeedSourceMissing {
		t.Fatalf("without a source: %v", err)
	}
	for url, want := range map[string]string{"https://panel.example/sub/token/native": "panel.example:443",
		"https://panel.example:8443/sub/token/native": "panel.example:8443", "https://[2001:db8::1]/sub/t": "2001:db8::1:443"} {
		if err := h.m.SetSource(Source{FeedURL: url}); err != nil {
			t.Fatal(err)
		}
		host, port, err := h.m.FeedHost()
		if got := host + ":" + strconv.Itoa(port); err != nil || got != want {
			t.Errorf("%s: %s, %v; want %s", url, got, err, want)
		}
	}
}
