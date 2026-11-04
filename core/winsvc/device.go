package winsvc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/service"
)

// Идентификатор устройства Windows (docs/08, «Устройство на компьютере»): то же, что ANDROID_ID на Android, — один
// пробный период на устройство (`device_id` у POST /v1/trial) и «тот же компьютер — то же устройство»
// (`Tayra-Device-Id`). Случайные 128 бит, созданные службой один раз и хранимые под DPAPI в state\device_id: новых
// сведений о компьютере и пользователе он не несёт (не MachineGuid, не серийный номер, не MAC), он один на компьютер
// для всех пользователей Windows (одно устройство на компьютер) и не меняется при переустановке приложения — пропадает
// только с папкой данных службы (её удаляет администратор) или с переустановкой Windows.

// StoreDeviceID — запись идентификатора в state\.
const StoreDeviceID = "device_id"

// CodeDeviceIDUnavailable — идентификатор не создать или не сохранить (тот же код, что у Android).
const CodeDeviceIDUnavailable = "device_id_unavailable"

// DefaultModel — имя устройства по умолчанию, если производитель и модель компьютера неизвестны (BIOS их не сообщает
// или сообщает заглушку): так же, как «Производитель Модель» Android, это лишь значение поля, пользователь его меняет.
const DefaultModel = "Windows PC"

// deviceIDRe — вид идентификатора: «win-» и 32 знака hex (панель принимает 1…128 знаков `[A-Za-z0-9._:-]`).
var deviceIDRe = regexp.MustCompile(`^win-[0-9a-f]{32}$`)

// DeviceIDResult — ответ device.id.
type DeviceIDResult struct {
	DeviceID string `json:"device_id"`
	// Model — «Производитель Модель» компьютера (BIOS: SystemManufacturer, SystemProductName) или DefaultModel.
	Model string `json:"model"`
}

// DeviceIDs — идентификатор и модель устройства. model — модель компьютера (Windows: реестр BIOS, machineModel); ""
// или ошибка — DefaultModel со строкой журнала.
type DeviceIDs struct {
	store service.Store
	log   engine.Logger
	model func() (string, error)

	mu sync.Mutex
}

// NewDeviceIDs — идентификатор в store.
func NewDeviceIDs(store service.Store, log engine.Logger, model func() (string, error)) *DeviceIDs {
	return &DeviceIDs{store: store, log: log, model: model}
}

// Get — идентификатор (нет — создаётся и сохраняется; испорчен — создаётся новый со строкой журнала: пробный период
// панель тогда считает для нового устройства) и модель.
func (d *DeviceIDs) Get() (DeviceIDResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	id, err := d.id()
	if err != nil {
		return DeviceIDResult{}, err
	}
	m, merr := d.model()
	m = strings.TrimSpace(m)
	if merr != nil || m == "" {
		reason := "the bios does not name it"
		if merr != nil {
			reason = redact.Line(merr.Error())
		}
		d.log.Log(engine.LevelInfo, fmt.Sprintf("computer model is unknown (%s): the default device name is %q", reason, DefaultModel))
		m = DefaultModel
	}
	return DeviceIDResult{DeviceID: id, Model: m}, nil
}

func (d *DeviceIDs) id() (string, error) {
	b, err := d.store.Load(StoreDeviceID)
	switch {
	case err == nil && deviceIDRe.Match(b):
		return string(b), nil
	case err == nil:
		d.log.Log(engine.LevelWarn, "device id record is damaged: a new device id is created (the panel sees a new device)")
	case !errors.Is(err, os.ErrNotExist):
		d.log.Log(engine.LevelWarn, "device id is not readable: a new device id is created (the panel sees a new device): "+
			redact.Line(err.Error()))
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", &service.CodeError{Code: CodeDeviceIDUnavailable, Message: "random device id: " + err.Error()}
	}
	id := "win-" + hex.EncodeToString(raw)
	if err := d.store.Save(StoreDeviceID, []byte(id)); err != nil {
		return "", &service.CodeError{Code: CodeDeviceIDUnavailable, Message: "save the device id: " + redact.Line(err.Error())}
	}
	d.log.Log(engine.LevelInfo, "device id created by the service (random, kept under dpapi)")
	return id, nil
}

// modelName — «Производитель Модель» из строк BIOS; заглушки производителей плат («To be filled by O.E.M.», «System
// Product Name», «Default string») и пустые строки не в счёт. Производитель — коротким именем (shortVendor):
// «Gigabyte Technology Co., Ltd.» + «B550 AORUS PRO V2» → «Gigabyte B550 AORUS PRO V2». Ничего годного — "".
func modelName(manufacturer, product string) string {
	var parts []string
	for i, s := range []string{manufacturer, product} {
		s = strings.Join(strings.Fields(s), " ")
		if s == "" || biosPlaceholder(s) {
			continue
		}
		if i == 0 {
			s = shortVendor(s)
		}
		if len(parts) == 1 && strings.HasPrefix(strings.ToLower(s), strings.ToLower(parts[0])) {
			parts[0] = s // «LENOVO» + «LENOVO 20XW» — без повтора
			continue
		}
		parts = append(parts, s)
	}
	// Имя устройства на панели — до 64 знаков: длиннее строку BIOS не тянем.
	out := []rune(strings.Join(parts, " "))
	if len(out) > 64 {
		out = out[:64]
	}
	return strings.TrimSpace(string(out))
}

// vendorNames — короткие имена производителей, которых в BIOS пишут длинно или заглавными; ключ — начало строки
// производителя в нижнем регистре.
var vendorNames = []struct{ prefix, name string }{
	{"micro-star international", "MSI"},
	{"asustek", "ASUS"},
	{"hewlett-packard", "HP"},
	{"lenovo", "Lenovo"},
	{"dell", "Dell"},
	{"acer", "Acer"},
	{"asrock", "ASRock"},
	{"gigabyte", "Gigabyte"},
	{"microsoft", "Microsoft"},
	{"samsung", "Samsung"},
	{"huawei", "Huawei"},
	{"xiaomi", "Xiaomi"},
	{"fujitsu", "Fujitsu"},
	{"toshiba", "Toshiba"},
	{"apple", "Apple"},
}

// legalWords — хвостовые слова в названии производителя, которые в имени устройства не нужны («Co., Ltd.», «Inc.»,
// «Corporation», «Technology» и т. п.); сравнение — без точек и запятых, в нижнем регистре.
var legalWords = map[string]bool{
	"co": true, "ltd": true, "inc": true, "corp": true, "corporation": true, "limited": true, "gmbh": true,
	"llc": true, "ag": true, "sa": true, "bv": true, "plc": true, "technology": true, "technologies": true,
	"computer": true, "computers": true, "international": true, "electronics": true,
}

// shortVendor — короткое имя производителя: известное (vendorNames) или строка без хвостовых юридических слов
// (legalWords); первое слово остаётся всегда, а строка без таких слов — как есть.
func shortVendor(s string) string {
	l := strings.ToLower(s)
	for _, v := range vendorNames {
		if strings.HasPrefix(l, v.prefix) {
			return v.name
		}
	}
	words := strings.Fields(s)
	n := len(words)
	for n > 1 && legalWords[strings.ToLower(strings.Trim(words[n-1], ".,"))] {
		n--
	}
	if n == len(words) {
		return s
	}
	return strings.TrimRight(strings.Join(words[:n], " "), ".,")
}

func biosPlaceholder(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{"to be filled by o.e.m.", "system product name", "system manufacturer", "default string",
		"not applicable", "not specified", "o.e.m.", "oem", "none", "unknown", "type1productconfigid"} {
		if l == p {
			return true
		}
	}
	return false
}
