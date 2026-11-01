//go:build !windows

package mobile

import "github.com/kfkmv/android-vpn-client/core/wgkey"

// Ключ WireGuard/AmneziaWG устройства — core/wgkey (общий со службой Windows); здесь — поверхность gomobile.

// NewWGPrivateKey — новый приватный ключ X25519 в base64 (wgkey.NewPrivate). Нет случайных байт — wg_private_key_invalid.
func NewWGPrivateKey() (string, error) { return wgkey.NewPrivate() }

// WGPublicKey — открытый ключ к приватному priv (wgkey.Public). priv не base64 от 32 байт — wg_private_key_invalid
// (текст без самого ключа).
func WGPublicKey(priv string) (string, error) { return wgkey.Public(priv) }
