// Package wgkey — ключ WireGuard/AmneziaWG устройства (VPN-system docs/04, «Ключ WireGuard приложения»): пару создаёт
// само приложение, приватный ключ не покидает устройство (Android — хранилище службы :vpn под ключом Keystore, Windows —
// state\ службы под DPAPI), панели — только открытый (PUT /v1/devices/{id}/wg-key). Формат — base64 от 32 байт, как у
// `wg genkey` и `wg pubkey`. Общий для core/mobile (Android) и службы Windows (core/service).
package wgkey

import (
	"crypto/rand"
	"encoding/base64"

	"golang.org/x/crypto/curve25519"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// NewPrivate — новый приватный ключ X25519 (Curve25519) в base64. Байты — из crypto/rand, ключ «зажат» по RFC 7748
// (как `wg genkey`). Нет случайных байт — wg_private_key_invalid.
func NewPrivate() (string, error) {
	var k [curve25519.ScalarSize]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", coreerr.Wrap(coreerr.WGKeyInvalid, err, "generate a wireguard private key")
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// Public — открытый ключ к приватному priv (оба в base64). priv не base64 от 32 байт — wg_private_key_invalid (текст
// без самого ключа).
func Public(priv string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(priv)
	if err != nil {
		return "", coreerr.New(coreerr.WGKeyInvalid, "wireguard private key is not base64")
	}
	if len(k) != curve25519.ScalarSize {
		return "", coreerr.New(coreerr.WGKeyInvalid, "wireguard private key has %d bytes, want %d", len(k), curve25519.ScalarSize)
	}
	pub, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", coreerr.Wrap(coreerr.WGKeyInvalid, err, "derive the wireguard public key")
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}
