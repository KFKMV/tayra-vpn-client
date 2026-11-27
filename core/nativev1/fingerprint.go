package nativev1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

// Fingerprint — отпечаток ленты без того, что не меняет подключений: порядка нод (place_order, порядок мест),
// выбора устройства (choice, choice_place, choice_protocol) и порядка ключей JSON. Ноды сортируются по имени, объект
// кодируется заново (encoding/json сортирует ключи), от него — SHA-256. Тот же отпечаток — служба оставляет туннель и
// только перечитывает список; другой — запускает туннель на новой ленте (docs/07-configuration.md, «Лента в службе»;
// служба Windows — docs/08, «Служба: автомат»).
func Fingerprint(body []byte) (string, error) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return "", coreerr.Wrap(coreerr.FeedJSONInvalid, err, "feed fingerprint")
	}
	delete(root, "place_order")
	delete(root, "choice")
	// settings.protocol — тот же выбор, что choice.protocol (решение Д5): подключения от него не меняются, служба
	// применяет его подбором по отметкам choice_protocol, без нового туннеля.
	if st, ok := root["settings"].(map[string]any); ok {
		delete(st, "protocol")
	}
	nodes, _ := root["nodes"].([]any)
	for _, n := range nodes {
		node, ok := n.(map[string]any)
		if !ok {
			continue
		}
		delete(node, "choice_place")
		eps, _ := node["endpoints"].([]any)
		for _, e := range eps {
			if ep, ok := e.(map[string]any); ok {
				delete(ep, "choice_protocol")
			}
		}
	}
	name := func(n any) string {
		if m, ok := n.(map[string]any); ok {
			if s, ok := m["name"].(string); ok {
				return s
			}
		}
		return ""
	}
	sort.SliceStable(nodes, func(i, j int) bool { return name(nodes[i]) < name(nodes[j]) })
	b, err := json.Marshal(root)
	if err != nil {
		return "", fmt.Errorf("encode feed fingerprint: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16]), nil
}

// SettingsFingerprint — отпечаток settings ленты без protocol (см. Fingerprint): JSON заново (ключи по порядку),
// от него SHA-256; settings нет (устройство не нашего приложения) — "".
func SettingsFingerprint(body []byte) (string, error) {
	var root struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal(body, &root); err != nil {
		return "", coreerr.Wrap(coreerr.FeedJSONInvalid, err, "settings fingerprint")
	}
	if root.Settings == nil {
		return "", nil
	}
	delete(root.Settings, "protocol")
	b, err := json.Marshal(root.Settings)
	if err != nil {
		return "", fmt.Errorf("encode settings fingerprint: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16]), nil
}
