//go:build windows

package winsvc

import (
	"bytes"
	"testing"
)

// TestDPAPI — секрет расшифровывается той же учётной записью и тем же purpose; другой purpose и испорченный блоб —
// ошибка; блоб не содержит секрет открытым текстом.
func TestDPAPI(t *testing.T) {
	secret := []byte("wg private key 0123456789abcdef")
	b, err := Protect(secret, "wg-key")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, secret) {
		t.Fatal("blob has the secret in clear")
	}
	got, err := Unprotect(b, "wg-key")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unprotect: %q, %v", got, err)
	}
	if _, err := Unprotect(b, "feed-token"); err == nil {
		t.Error("other purpose decrypted the blob")
	}
	bad := bytes.Clone(b)
	bad[len(bad)-1] ^= 0xff
	if _, err := Unprotect(bad, "wg-key"); err == nil {
		t.Error("tampered blob decrypted")
	}
	if _, err := Protect(secret, ""); err == nil {
		t.Error("empty purpose accepted")
	}
	if _, err := Unprotect(nil, "wg-key"); err == nil {
		t.Error("empty blob accepted")
	}
	if _, err := Protect(nil, "empty"); err == nil {
		t.Error("empty secret accepted")
	}
}
