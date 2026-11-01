//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/kfkmv/android-vpn-client/core/service"
)

// dpapiStore — service.Store службы: файл state\<имя>.bin на запись, содержимое — под DPAPI (Protect, энтропия —
// «tayra/<имя>»: блоб одной записи не расшифруется как другая). Запись — через временный файл и переименование: сбой
// посреди записи не оставляет половину секрета.
type dpapiStore struct{ dir string }

var _ service.Store = dpapiStore{}

var storeName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func (s dpapiStore) path(name string) (string, error) {
	if !storeName.MatchString(name) {
		return "", fmt.Errorf("state record name %q", name)
	}
	return filepath.Join(s.dir, name+".bin"), nil
}

func (s dpapiStore) Load(name string) ([]byte, error) {
	p, err := s.path(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	out, err := Unprotect(b, "tayra/"+name)
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", name, err)
	}
	return out, nil
}

func (s dpapiStore) Save(name string, data []byte) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	b, err := Protect(data, "tayra/"+name)
	if err != nil {
		return fmt.Errorf("state %s: %w", name, err)
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("state %s: %w", name, err)
	}
	if err := os.Rename(tmp, p); err != nil {
		return errors.Join(fmt.Errorf("state %s: %w", name, err), os.Remove(tmp))
	}
	return nil
}

func (s dpapiStore) Delete(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}
