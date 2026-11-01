package service

import (
	"errors"
	"os"
	"sync"
)

// Store — секреты и состояние службы: на Windows — файлы state\ под DPAPI (core/winsvc), в тестах — память. Нет записи
// — ошибка os.ErrNotExist.
type Store interface {
	Load(name string) ([]byte, error)
	Save(name string, data []byte) error
	Delete(name string) error
}

// Имена записей хранилища.
const (
	// StoreSource — Source (адрес ленты с токеном).
	StoreSource = "feed_source"
	// StoreFeed — последняя лента (savedFeed).
	StoreFeed = "feed"
	// StoreIntent — пользователь подключил VPN и не отключал (для сверки kill switch после перезапуска службы).
	StoreIntent = "intent"
	// StoreWGKey — приватный ключ WireGuard/AmneziaWG устройства.
	StoreWGKey = "wg_private_key"
)

// MemStore — Store в памяти (тесты и отладка).
type MemStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *MemStore) Load(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

func (s *MemStore) Save(name string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[name] = append([]byte(nil), data...)
	return nil
}

func (s *MemStore) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, name)
	return nil
}

func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }
