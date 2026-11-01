//go:build !windows

// Package mobile — поверхность tayra-core для gomobile bind (Kotlin-служба процесса :vpn). Только простые типы:
// строки, []byte, числа, error, интерфейс Platform (его реализует служба) и объект Tunnel. Ошибка доходит до Kotlin исключением, его текст начинается с кода
// («engine_not_built: …», coreerr.Error), служба берёт код до первого двоеточия (docs/05-errors.md).
//
// Пакет собирается только не под Windows (Android и тесты на Linux): на Windows ядро зовёт служба tayra-service
// напрямую (core/winsvc, docs/08-windows-architecture.md).
package mobile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/coreinfo"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/tunnel"
)

// CoreVersion — версия tayra-core (coreinfo.Version); попадает в журнал службы при запуске.
const CoreVersion = coreinfo.Version

// Version — версия tayra-core (константы gomobile не экспортирует в Kotlin как значения).
func Version() string { return CoreVersion }

// Engines — JSON-список адаптеров сборки с версиями и лицензиями (coreinfo.Engines): служба пишет его в журнал при
// запуске, экран «О приложении» показывает лицензии.
func Engines() (string, error) {
	out, err := coreinfo.Engines()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("encode engines: %w", err)
	}
	return string(b), nil
}

// FeedSummary — что служба и интерфейс узнают о ленте без параметров серверов: адресов, ключей и UUID здесь нет.
type FeedSummary struct {
	Active         bool   `json:"active"`
	VPNBlocked     bool   `json:"vpn_blocked"`
	OverLimit      bool   `json:"over_device_limit"`
	Pinned         bool   `json:"pinned"`
	PinUnavailable bool   `json:"pin_unavailable"`
	ChoiceProtocol string `json:"choice_protocol"`
	// ChoiceCountry и ChoiceCity — выбранное место (choice.place ленты); "" — место «Авто». Подбор «Авто» службы
	// (Ф1-4) по ним решает, можно ли уходить в другие места.
	ChoiceCountry string `json:"choice_country"`
	ChoiceCity    string `json:"choice_city"`
	// UpdateMinutes — как часто служба перечитывает ленту, пока VPN подключён (update_minutes ленты).
	UpdateMinutes int `json:"update_minutes"`
	// Fingerprint — отпечаток подключений ленты без порядка нод и отметок выбора (feedFingerprint): тот же — новый
	// туннель не нужен (смена только порядка мест или выбора — не повод переподключаться, VPN-system docs/19).
	Fingerprint string `json:"fingerprint"`
	// SettingsFingerprint — отпечаток настроек устройства ленты (settings без protocol: выбор протокола применяется по
	// отметкам choice_protocol, туннель ради него не перестраивается); "" — у ленты нет settings. Другой — служба
	// применила новые настройки маршрутизации и сообщает это («Настройки применены», docs/07, «Лента в службе»).
	SettingsFingerprint string           `json:"settings_fingerprint"`
	Endpoints           []EndpointStatus `json:"endpoints"`
	Notices             []string         `json:"notices"`
}

// EndpointStatus — вход и может ли эта сборка его запустить: Status "" — может, иначе код (engine_not_built,
// profile_unsupported, engine_unsupported, endpoint_invalid, причина unavailable ленты). Key — «нода/id»: им служба
// выбирает вход (StartOptions.endpoint, Tunnel.Select, Tunnel.Probe).
type EndpointStatus struct {
	Key          string `json:"key"`
	Node         string `json:"node"`
	Country      string `json:"country"`
	City         string `json:"city"`
	EndpointID   string `json:"endpoint_id"`
	Profile      string `json:"profile"`
	ProfileLabel string `json:"profile_label"`
	Engine       string `json:"engine"`
	// CityLocal — город на языках интерфейса (city_local ноды): для уведомлений службы.
	CityLocal map[string]string `json:"city_local,omitempty"`
	// Choice — вход выбора устройства: ChoicePlace (нода в выбранном месте; при «Авто» — все) и ChoiceProtocol (вход
	// подходит под выбранный протокол; при «Авто» — все). У записей unavailable ChoiceProtocol — false.
	Choice         bool   `json:"choice"`
	ChoicePlace    bool   `json:"choice_place"`
	ChoiceProtocol bool   `json:"choice_protocol"`
	Status         string `json:"status"`
}

// InspectFeed разбирает ленту native-v1 и возвращает JSON FeedSummary: каждый вход — со статусом, замечания
// разбора — строками для журнала.
func InspectFeed(body []byte) (string, error) {
	f, err := nativev1.Parse(body)
	if err != nil {
		return "", err
	}
	r, err := tunnel.Registry()
	if err != nil {
		return "", err
	}
	c := f.Config
	fp, err := feedFingerprint(body)
	if err != nil {
		return "", err
	}
	sfp, err := settingsFingerprint(body)
	if err != nil {
		return "", err
	}
	s := FeedSummary{Active: c.Active, VPNBlocked: c.VPNBlocked, OverLimit: c.OverLimit, Pinned: c.Pinned,
		PinUnavailable: c.PinUnavailable, ChoiceProtocol: c.Choice.Protocol, UpdateMinutes: c.UpdateMinutes,
		Fingerprint: fp, SettingsFingerprint: sfp, Endpoints: []EndpointStatus{}, Notices: []string{}}
	if p := c.Choice.Place; p != nil {
		s.ChoiceCountry, s.ChoiceCity = p.Country, p.City
	}
	for _, n := range f.Notices {
		s.Notices = append(s.Notices, n.String())
	}
	for i, n := range c.Nodes {
		for j, e := range n.Endpoints {
			st := EndpointStatus{Key: tunnel.Key(n.Name, e.Endpoint.ID), Node: n.Name, Country: n.Country, City: n.City,
				CityLocal: n.CityLocal, EndpointID: e.Endpoint.ID, Profile: e.Profile, ProfileLabel: e.ProfileLabel,
				Engine: e.Engine, Choice: n.ChoicePlace && e.ChoiceProtocol, ChoicePlace: n.ChoicePlace,
				ChoiceProtocol: e.ChoiceProtocol}
			switch {
			case !f.Usable(i, j):
				st.Status = noticeStatus(f, n.Name, e.Endpoint.ID)
			default:
				st.Status = coreerr.Code(r.Check(e))
			}
			s.Endpoints = append(s.Endpoints, st)
		}
		for _, u := range n.Unavailable {
			s.Endpoints = append(s.Endpoints, EndpointStatus{Key: tunnel.Key(n.Name, u.ID), Node: n.Name, Country: n.Country, City: n.City,
				CityLocal: n.CityLocal, EndpointID: u.ID, Profile: u.Profile, ProfileLabel: u.ProfileLabel,
				ChoicePlace: n.ChoicePlace, Status: u.Reason})
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("encode feed summary: %w", err)
	}
	return string(b), nil
}

// noticeStatus — статус входа с замечанием разбора: незнакомый движок — engine_unsupported, остальное — код
// замечания (profile_unknown, endpoint_invalid).
func noticeStatus(f nativev1.Feed, node, id string) string {
	for _, x := range f.Notices {
		if x.Node != node || x.EndpointID != id {
			continue
		}
		if x.Code == nativev1.NoticeEngineUnknown {
			return coreerr.EngineUnsupported
		}
		return x.Code
	}
	return coreerr.EndpointInvalid
}

// DefaultEndpoint — вход, с которого служба начинает подключение, если интерфейс не выбрал свой: первый вход выбора
// устройства (место и протокол — choice_place и choice_protocol ленты), который эта сборка может запустить; нет
// такого — первый запускаемый вход в порядке ленты (порядок мест задаёт сервер, place_order). Нет ни одного —
// no_usable_endpoint. Правило явное и описано в docs/07-configuration.md; подбор «Авто» с замерами — Ф1-4.
func DefaultEndpoint(feed []byte) (string, error) {
	out, err := InspectFeed(feed)
	if err != nil {
		return "", err
	}
	var s FeedSummary
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		return "", fmt.Errorf("decode feed summary: %w", err)
	}
	first := ""
	for _, e := range s.Endpoints {
		if e.Status != "" {
			continue
		}
		if e.Choice {
			return e.Key, nil
		}
		if first == "" {
			first = e.Key
		}
	}
	if first == "" {
		return "", coreerr.New(coreerr.NoUsableEndpoint, "feed has no endpoint this build can start")
	}
	return first, nil
}

// feedFingerprint — отпечаток ленты без того, что не меняет подключений: порядка нод (place_order, порядок мест),
// выбора устройства (choice, choice_place, choice_protocol) и порядка ключей JSON. Ноды сортируются по имени, объект
// кодируется заново (encoding/json сортирует ключи), от него — SHA-256. Тот же отпечаток — служба оставляет туннель и
// только перечитывает список; другой — запускает туннель на новой ленте (docs/07-configuration.md, «Лента в службе»).
func feedFingerprint(body []byte) (string, error) {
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

// settingsFingerprint — отпечаток settings ленты без protocol (см. feedFingerprint): JSON заново (ключи по порядку),
// от него SHA-256; settings нет (устройство не нашего приложения) — "".
func settingsFingerprint(body []byte) (string, error) {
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
