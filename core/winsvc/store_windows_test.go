//go:build windows

package winsvc

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestDPAPIStore — запись state\ под DPAPI: читается обратно, на диске — не открытый текст, нет записи — os.ErrNotExist,
// имя с путём — отказ, блоб одной записи не читается как другая (энтропия — имя).
func TestDPAPIStore(t *testing.T) {
	s := dpapiStore{dir: t.TempDir()}
	secret := []byte(`{"feed_url":"https://panel.example/sub/token-123/native"}`)
	if err := s.Save("feed_source", secret); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load("feed_source")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("load: %q %v", got, err)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "feed_source.bin"))
	if err != nil || bytes.Contains(raw, []byte("token-123")) {
		t.Fatalf("file is not protected: %v", err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "feed.bin"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("feed"); err == nil {
		t.Fatal("a blob of another record is read")
	}
	if err := s.Delete("feed_source"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("feed_source"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after delete: %v", err)
	}
	if err := s.Save(`..\x`, secret); err == nil {
		t.Fatal("a path as a record name is accepted")
	}
}
