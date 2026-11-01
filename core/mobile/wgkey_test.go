//go:build !windows

package mobile

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// TestWGPublicKeyVector — открытый ключ по вектору RFC 7748, раздел 6.1 (Алиса).
func TestWGPublicKeyVector(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := WGPublicKey(base64.StdEncoding.EncodeToString(priv))
	if err != nil {
		t.Fatal(err)
	}
	if got != base64.StdEncoding.EncodeToString(want) {
		t.Errorf("public key %s, want %s", got, base64.StdEncoding.EncodeToString(want))
	}
}

// TestNewWGPrivateKey — новый ключ: 32 байта, зажат по RFC 7748, каждый раз другой, открытый ключ выводится.
func TestNewWGPrivateKey(t *testing.T) {
	a, err := NewWGPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewWGPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two keys are equal")
	}
	k, err := base64.StdEncoding.DecodeString(a)
	if err != nil || len(k) != 32 {
		t.Fatalf("key %q: %v (%d bytes)", a, err, len(k))
	}
	if k[0]&7 != 0 || k[31]&128 != 0 || k[31]&64 == 0 {
		t.Errorf("key is not clamped: %x … %x", k[0], k[31])
	}
	pub, err := WGPublicKey(a)
	if err != nil || len(pub) != 44 {
		t.Errorf("public key %q: %v", pub, err)
	}
}

// TestWGPublicKeyInvalid — испорченный ключ: код wg_private_key_invalid, сам ключ в текст не попадает.
func TestWGPublicKeyInvalid(t *testing.T) {
	for _, priv := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		_, err := WGPublicKey(priv)
		if coreerr.Code(err) != coreerr.WGKeyInvalid {
			t.Errorf("%q: %v", priv, err)
		}
		if priv != "" && strings.Contains(err.Error(), priv) {
			t.Errorf("error leaks the key: %v", err)
		}
		if !strings.HasPrefix(err.Error(), coreerr.WGKeyInvalid+": ") {
			t.Errorf("error does not start with the code: %v", err)
		}
	}
}
