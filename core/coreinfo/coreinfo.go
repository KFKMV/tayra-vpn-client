// Package coreinfo — что за ядро в этой сборке: версия tayra-core и движки с версиями и лицензиями. Общее для
// поверхности gomobile (core/mobile, служба Android) и службы Windows (core/winsvc, метод status канала): обе
// отдают один и тот же список в одном и том же JSON.
package coreinfo

import (
	"github.com/kfkmv/android-vpn-client/core/tunnel"
)

// Version — версия tayra-core; попадает в журнал службы при запуске (Android и Windows).
const Version = "0.2.0"

// Engine — движок в ответе Engines.
type Engine struct {
	Name     string   `json:"name"`
	Engines  []string `json:"engines"`
	Profiles []string `json:"profiles"`
	Module   string   `json:"module"`
	Version  string   `json:"version"`
	License  string   `json:"license"`
	Built    bool     `json:"built"`
	// Takes — входы другого движка ленты, которые запускает этот адаптер (engine.Info.Takes), с причиной: служба
	// пишет список в журнал при запуске, так замена видна.
	Takes []Take `json:"takes,omitempty"`
}

// Take — замена движка (engine.Takeover).
type Take struct {
	Engine   string   `json:"engine"`
	Profile  string   `json:"profile"`
	Networks []string `json:"networks"`
	Reason   string   `json:"reason"`
}

// Engines — адаптеры сборки с версиями и лицензиями (tunnel.Registry).
func Engines() ([]Engine, error) {
	r, err := tunnel.Registry()
	if err != nil {
		return nil, err
	}
	var out []Engine
	for _, a := range r.Adapters() {
		i := a.Info()
		e := Engine{Name: i.Name, Engines: i.Engines, Profiles: i.Profiles, Module: i.Module,
			Version: i.Version, License: i.License, Built: i.Built}
		for _, t := range i.Takes {
			e.Takes = append(e.Takes, Take{Engine: t.Engine, Profile: t.Profile, Networks: t.Networks, Reason: t.Reason})
		}
		out = append(out, e)
	}
	return out, nil
}
