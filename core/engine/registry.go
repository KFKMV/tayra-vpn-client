package engine

import (
	"context"
	"fmt"
	"slices"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
)

// Registry — адаптеры по значению engine ленты и явные замены (Info.Takes).
type Registry struct {
	byEngine map[string]Adapter
	adapters []Adapter
}

// NewRegistry — реестр адаптеров. Два адаптера на один engine или две замены одного входа — ошибка: выбор между
// ними не делается молча.
func NewRegistry(adapters ...Adapter) (*Registry, error) {
	r := &Registry{byEngine: map[string]Adapter{}}
	takes := map[string]string{}
	for _, a := range adapters {
		info := a.Info()
		for _, e := range info.Engines {
			if prev, ok := r.byEngine[e]; ok {
				return nil, fmt.Errorf("engine %q is served by both %s and %s", e, prev.Info().Name, info.Name)
			}
			r.byEngine[e] = a
		}
		for _, t := range info.Takes {
			if len(t.Networks) == 0 || t.Reason == "" {
				return nil, fmt.Errorf("%s takes %s/%s without networks or a reason", info.Name, t.Engine, t.Profile)
			}
			for _, n := range t.Networks {
				k := t.Engine + "/" + t.Profile + "/" + n
				if prev, ok := takes[k]; ok {
					return nil, fmt.Errorf("endpoint %s is taken by both %s and %s", k, prev, info.Name)
				}
				takes[k] = info.Name
			}
		}
		r.adapters = append(r.adapters, a)
	}
	return r, nil
}

// Route — адаптер, который запускает вход e: замена (Info.Takes), если вход под неё подпадает, иначе адаптер
// движка ленты (Lookup). takeover — замена, если она сработала (nil — адаптер движка ленты): вызывающий пишет её
// в журнал.
func (r *Registry) Route(e nativev1.Endpoint) (a Adapter, takeover *Takeover, err error) {
	for _, a := range r.adapters {
		for _, t := range a.Info().Takes {
			if t.Matches(e) {
				return a, &t, nil
			}
		}
	}
	a, err = r.Lookup(e.Engine)
	return a, nil, err
}

// Adapters — адаптеры по порядку регистрации.
func (r *Registry) Adapters() []Adapter { return slices.Clone(r.adapters) }

// Lookup — адаптер движка engine; незнакомый движок — engine_unsupported.
func (r *Registry) Lookup(engine string) (Adapter, error) {
	a, ok := r.byEngine[engine]
	if !ok {
		return nil, coreerr.New(coreerr.EngineUnsupported, "engine %q is not supported by this app version", engine)
	}
	return a, nil
}

// Check — может ли эта сборка запустить вход e адаптером из Route: nil или ошибка с кодом.
func (r *Registry) Check(e nativev1.Endpoint) error {
	a, _, err := r.Route(e)
	if err != nil {
		return err
	}
	return a.Check(e)
}

// Stub — адаптер, ядро которого не встроено в эту сборку: профиль своего списка — engine_not_built, чужой —
// profile_unsupported. Ничего не запускает и об этом говорит. Нужен сборкам без ядра (например, без тега with_quic
// для TUIC) и тестам.
type Stub struct{ Desc Info }

func (s Stub) Info() Info { return s.Desc }

func (s Stub) Check(e nativev1.Endpoint) error {
	if !slices.Contains(s.Desc.Profiles, e.Profile) {
		return coreerr.New(coreerr.ProfileUnsupported, "profile %q is not supported by the %s adapter", e.Profile, s.Desc.Name)
	}
	return coreerr.New(coreerr.EngineNotBuilt, "%s %s is not built into this app build", s.Desc.Module, s.Desc.Version)
}

func (s Stub) NewOutbound(_ context.Context, cfg OutboundConfig) (Outbound, error) {
	if err := s.Check(cfg.Endpoint); err != nil {
		return nil, err
	}
	// Check заглушки всегда возвращает ошибку; сюда не дойти.
	return nil, coreerr.New(coreerr.EngineNotBuilt, "%s is a stub", s.Desc.Name)
}

// CheckProfile — профиль e есть в списке адаптера info, и движок ленты — его (или вход подпадает под его замену
// Info.Takes): nil или profile_unsupported. Общая первая проверка Check настоящих адаптеров.
func CheckProfile(info Info, e nativev1.Endpoint) error {
	taken := slices.ContainsFunc(info.Takes, func(t Takeover) bool { return t.Matches(e) })
	if !slices.Contains(info.Profiles, e.Profile) || (!slices.Contains(info.Engines, e.Engine) && !taken) {
		return coreerr.New(coreerr.ProfileUnsupported, "profile %q (engine %q) is not supported by the %s adapter",
			e.Profile, e.Engine, info.Name)
	}
	return nil
}
