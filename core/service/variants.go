package service

import (
	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/tunnel"
)

// Variant — вход ленты для интерфейса (как VpnVariant Android): без адресов, ключей и UUID.
type Variant struct {
	Key            string `json:"key"`
	Country        string `json:"country"`
	City           string `json:"city"`
	Profile        string `json:"profile"`
	ProfileLabel   string `json:"profile_label"`
	ChoicePlace    bool   `json:"choice_place"`
	ChoiceProtocol bool   `json:"choice_protocol"`
	// Status — "" (сборка может запустить вход) или код (engine_not_built, profile_unsupported, причина unavailable…).
	Status string `json:"status"`
}

// feedView — что автомату нужно от ленты: входы для интерфейса, кандидаты подключения и выбор устройства.
type feedView struct {
	variants []Variant
	// candidates — ключи входов выбора устройства (место и протокол — choice_place и choice_protocol ленты), которые эта
	// сборка может запустить, в порядке ленты (порядок мест задаёт сервер, place_order): подбор идёт по ним по очереди.
	candidates     []string
	placePinned    bool
	protocolPinned bool
	// exclude — сети tun_exclude, lan — настройка lan_bypass, direct — в ленте есть правила «мимо VPN» для сайтов или
	// final direct (kill switch Windows: core/winsvc/firewall.Rules).
	exclude []string
	lan     bool
	direct  bool
}

// inspect — разбор ленты (те же правила входа, что mobile.InspectFeed и mobile.DefaultEndpoint службы Android: вход
// выбора — n.ChoicePlace && e.ChoiceProtocol, годный — без замечаний разбора и с ответом реестра nil).
func inspect(body []byte) (feedView, error) {
	f, err := nativev1.Parse(body)
	if err != nil {
		return feedView{}, err
	}
	reg, err := tunnel.Registry()
	if err != nil {
		return feedView{}, err
	}
	v := feedView{variants: []Variant{}, placePinned: f.Config.Choice.Place != nil, protocolPinned: f.Config.Choice.Protocol != "" &&
		f.Config.Choice.Protocol != "auto"}
	for i, n := range f.Config.Nodes {
		for j, e := range n.Endpoints {
			st := Variant{Key: tunnel.Key(n.Name, e.Endpoint.ID), Country: n.Country, City: n.City, Profile: e.Profile,
				ProfileLabel: e.ProfileLabel, ChoicePlace: n.ChoicePlace, ChoiceProtocol: e.ChoiceProtocol}
			if !f.Usable(i, j) {
				st.Status = coreerr.EndpointInvalid
				if c := coreerr.Code(reg.Check(e)); c != "" {
					st.Status = c
				}
			} else {
				st.Status = coreerr.Code(reg.Check(e))
			}
			if st.Status == "" && n.ChoicePlace && e.ChoiceProtocol {
				v.candidates = append(v.candidates, st.Key)
			}
			v.variants = append(v.variants, st)
		}
		for _, u := range n.Unavailable {
			v.variants = append(v.variants, Variant{Key: tunnel.Key(n.Name, u.ID), Country: n.Country, City: n.City,
				Profile: u.Profile, ProfileLabel: u.ProfileLabel, ChoicePlace: n.ChoicePlace, Status: u.Reason})
		}
	}
	if s := f.Config.Settings; s != nil {
		v.exclude, v.lan = s.Routing.TunExclude, s.LANBypass
		v.direct = s.Routing.Final == "direct"
		for _, r := range s.Routing.Rules {
			v.direct = v.direct || r.Outbound == "direct"
		}
	}
	return v, nil
}

// noWorkingCode — отказ «ни один вариант не ответил»: протокол выбран — protocol_not_responding, место выбрано —
// place_not_responding (служба сама в другую страну не уходит, VPN-system docs/19), иначе no_working_endpoint.
func (v feedView) noWorkingCode() string {
	switch {
	case v.protocolPinned:
		return CodeProtocolNotResponding
	case v.placePinned:
		return CodePlaceNotResponding
	}
	return CodeNoWorkingEndpoint
}
