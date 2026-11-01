package service

import (
	"fmt"
	"sync"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/wgkey"
)

// WGKeys — ключ WireGuard/AmneziaWG устройства у службы (как WgKeys.kt Android): пару создаёт служба, приватный — только
// в хранилище (Windows: state\ под DPAPI) и в параметрах запуска ядра; наружу (интерфейсу, панели) — только открытый.
// В журнал ключи не пишутся.
type WGKeys struct {
	store Store
	log   engine.Logger
	mu    sync.Mutex
}

// NewWGKeys — ключи в store.
func NewWGKeys(store Store, log engine.Logger) *WGKeys { return &WGKeys{store: store, log: log} }

// Public — открытый ключ (wg.key). Ключа нет, он не читается (с записью в журнал) или rotate — создаётся новая пара:
// интерфейс сам сравнит ключ с принятым панелью и пришлёт новый (PUT /v1/devices/{id}/wg-key). Хранилище отказало —
// wg_key_store_failed.
func (k *WGKeys) Public(rotate bool) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !rotate {
		if priv := k.read(); priv != "" {
			return wgkey.Public(priv)
		}
	}
	priv, err := wgkey.NewPrivate()
	if err != nil {
		return "", err
	}
	if err := k.store.Save(StoreWGKey, []byte(priv)); err != nil {
		return "", codeErr(CodeWGKeyStoreFailed, "save the wireguard key: %s", redact.Line(err.Error()))
	}
	k.log.Log(engine.LevelInfo, fmt.Sprintf("new wireguard key pair created by the service (%s)",
		map[bool]string{true: "rotation requested", false: "no usable key"}[rotate]))
	return wgkey.Public(priv)
}

// Private — приватный ключ для ядра (tunnel.Options.WGPrivateKey). Нет — "" со строкой журнала: входы WireGuard и
// AmneziaWG получают wg_private_key_missing, остальные работают.
func (k *WGKeys) Private() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	priv := k.read()
	if priv == "" {
		k.log.Log(engine.LevelInfo, "no wireguard key on the device yet: wireguard/amneziawg endpoints get wg_private_key_missing")
	}
	return priv
}

// read — ключ из хранилища; не читается или испорчен — удаляется с записью в журнал (следующий запрос создаст новый).
func (k *WGKeys) read() string {
	b, err := k.store.Load(StoreWGKey)
	if isNotExist(err) {
		return ""
	}
	if err == nil {
		if _, err = wgkey.Public(string(b)); err == nil {
			return string(b)
		}
	}
	k.log.Log(engine.LevelError, "wireguard key is not readable and is removed; a new pair will be created: "+redact.Line(err.Error()))
	if derr := k.store.Delete(StoreWGKey); derr != nil && !isNotExist(derr) {
		k.log.Log(engine.LevelError, "wireguard key is not removed: "+redact.Line(derr.Error()))
	}
	return ""
}
