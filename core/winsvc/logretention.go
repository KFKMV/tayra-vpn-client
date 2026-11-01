package winsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Срок хранения журнала службы Windows — та же локальная настройка log_retention_days, что у Android (решение владельца
// 01.11.2026: «как в Android, на выбор»; docs/07, «Служба Windows» и «Локальные настройки»): те же варианты и то же
// значение по умолчанию. Значение выбирает пользователь в приложении («Поддержка» → «Хранить журнал»), интерфейс
// владельца передаёт его службе методом log.retention, служба хранит его в state\log_retention и применяет сама при
// запуске, при ротации, при смене и раз в час.

// LogRetentionChoices — варианты log_retention_days (как в app/lib/src/settings/local_settings.dart).
var LogRetentionChoices = []int{0, 1, 3, 7, 14, 30}

// DefaultLogRetentionDays — значение, пока приложение срока службе не передавало: «Не хранить» (0), как у новой
// установки Android (решение владельца 27.10.2026). Откуда взят срок — в первой строке журнала при запуске.
const DefaultLogRetentionDays = 0

// StoreLogRetention — запись срока в state\ (под DPAPI, как остальные записи службы).
const StoreLogRetention = "log_retention"

// ValidLogRetention — days — один из LogRetentionChoices.
func ValidLogRetention(days int) bool { return slices.Contains(LogRetentionChoices, days) }

// LogRetentionParams — параметры log.retention.
type LogRetentionParams struct {
	// Days — log_retention_days: 0, 1, 3, 7, 14 или 30.
	Days int `json:"days"`
}

// LogRetentionResult — ответ log.retention: срок, который служба применяет теперь, и изменился ли он.
type LogRetentionResult struct {
	Days    int  `json:"days"`
	Changed bool `json:"changed"`
}

type logRetentionRecord struct {
	Days    int   `json:"days"`
	SetAtMS int64 `json:"set_at_ms"`
}

// LoadLogRetention — срок из state\log_retention. Записи нет — DefaultLogRetentionDays («no setting yet, the
// default»); не читается или испорчена — тоже он, с причиной в From (строка журнала при запуске): журнал службы при
// этом не пишется на диск, пока приложение не передаст срок снова.
func LoadLogRetention(store service.Store) LogRetention {
	b, err := store.Load(StoreLogRetention)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return LogRetention{Days: DefaultLogRetentionDays, From: "no setting yet, the default"}
	case err != nil:
		return LogRetention{Days: DefaultLogRetentionDays,
			From: "the default: the saved setting is not readable (" + redact.Line(err.Error()) + ")"}
	}
	var r logRetentionRecord
	if err := json.Unmarshal(b, &r); err != nil || !ValidLogRetention(r.Days) {
		return LogRetention{Days: DefaultLogRetentionDays, From: "the default: the saved setting is damaged"}
	}
	return LogRetention{Days: r.Days, From: "the saved setting"}
}

// SaveLogRetention — срок в state\log_retention.
func SaveLogRetention(store service.Store, days int) error {
	b, err := json.Marshal(logRetentionRecord{Days: days, SetAtMS: time.Now().UnixMilli()})
	if err != nil {
		return fmt.Errorf("encode the log retention: %w", err)
	}
	if err := store.Save(StoreLogRetention, b); err != nil {
		return fmt.Errorf("save the log retention: %w", err)
	}
	return nil
}
