//go:build windows

package firewall

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Чужие фильтры блокировки (проверка сети мимо туннеля службы, docs/08, «Проверка сети без VPN»): kill switch другого VPN
// (NordVPN и др.), антивирус или межсетевой экран, которые блокируют соединения программ на слое ALE connect, пока их
// VPN не подключён. Служба только читает список фильтров и имена их provider: ничего не добавляет и не меняет.

// Blocker — provider WFP другой программы и сколько у него фильтров блокировки на ALE connect (IPv4 и IPv6).
type Blocker struct {
	// Name — имя provider (displayData.name), как его показывает netsh wfp show state; без адресов и условий фильтров.
	// У фильтров без provider — NoProvider.
	Name    string
	Filters int
}

// NoProvider — имя для фильтров блокировки без provider (так их ставят некоторые программы; Windows ставит свои
// со своими provider). Их провайдера не назвать — только посчитать.
const NoProvider = "(no provider)"

// microsoftProviders — provider самой Windows (fwpmu.h): межсетевой экран Защитника Windows (MPSSVC_WF, MPSSVC_WSH),
// IKE и IPsec, шаблоны TCP. Их фильтры блокировки — правила межсетевого экрана и защиты служб, а не kill switch другой
// программы; в список чужих они не идут. Кроме этих ключей пропускаются provider с именами Windows (microsoftName,
// foreign.go): у Windows их больше, чем объявлено в fwpmu.h.
var microsoftProviders = []windows.GUID{
	// FWPM_PROVIDER_MPSSVC_WF decc16ca-3f33-4346-be1e-8fb4ae0f3d62
	{Data1: 0xdecc16ca, Data2: 0x3f33, Data3: 0x4346, Data4: [8]byte{0xbe, 0x1e, 0x8f, 0xb4, 0xae, 0x0f, 0x3d, 0x62}},
	// FWPM_PROVIDER_MPSSVC_WSH 4b153735-1049-4480-aab4-d1b9bdc03710
	{Data1: 0x4b153735, Data2: 0x1049, Data3: 0x4480, Data4: [8]byte{0xaa, 0xb4, 0xd1, 0xb9, 0xbd, 0xc0, 0x37, 0x10}},
	// FWPM_PROVIDER_IKEEXT 10ad9216-ccde-456c-8b16-e9f04e60a90b
	{Data1: 0x10ad9216, Data2: 0xccde, Data3: 0x456c, Data4: [8]byte{0x8b, 0x16, 0xe9, 0xf0, 0x4e, 0x60, 0xa9, 0x0b}},
	// FWPM_PROVIDER_IPSEC_DOSP_CONFIG 3c6c05a9-c05c-4bb9-8338-2327814ce8bf
	{Data1: 0x3c6c05a9, Data2: 0xc05c, Data3: 0x4bb9, Data4: [8]byte{0x83, 0x38, 0x23, 0x27, 0x81, 0x4c, 0xe8, 0xbf}},
	// FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD 896aa19e-9a34-4bcb-ae79-beb9127c84b9
	{Data1: 0x896aa19e, Data2: 0x9a34, Data3: 0x4bcb, Data4: [8]byte{0xae, 0x79, 0xbe, 0xb9, 0x12, 0x7c, 0x84, 0xb9}},
	// FWPM_PROVIDER_TCP_TEMPLATES 76cfcd30-3394-432d-bed3-441ae50e63c3
	{Data1: 0x76cfcd30, Data2: 0x3394, Data3: 0x432d, Data4: [8]byte{0xbe, 0xd3, 0x44, 0x1a, 0xe5, 0x0e, 0x63, 0xc3}},
}

// ForeignConnectBlocks — provider других программ с фильтрами блокировки (FWP_ACTION_BLOCK) на слоях
// FWPM_LAYER_ALE_AUTH_CONNECT_V4 и _V6, по убыванию числа фильтров. Свои фильтры службы (ProviderKey, SublayerKey) и
// provider Windows (microsoftProviders, имена «Microsoft …», «Windows …») не входят. Сессия — своя, короткая и
// динамическая (FWPM_SESSION_FLAG_DYNAMIC): с сессией kill switch службы (Firewall) она не пересекается, ни одна
// транзакция kill switch её не ждёт. Чтение списка фильтров требует прав администратора (у службы — LocalSystem).
func ForeignConnectBlocks() ([]Blocker, error) {
	dd, err := displayData("Tayra VPN", "direct network check: reading block filters of other programs (nothing is added)")
	if err != nil {
		return nil, err
	}
	s := wtFwpmSession0{displayData: *dd, flags: cFWPM_SESSION_FLAG_DYNAMIC, txnWaitTimeoutInMSec: 5000}
	var session uintptr
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &s, unsafe.Pointer(&session)); err != nil {
		return nil, fmt.Errorf("wfp: FwpmEngineOpen0: %w", err)
	}
	counts, err := connectBlockCounts(session)
	var list []Blocker
	if err == nil {
		list = blockerNames(session, counts)
	}
	if cerr := fwpmEngineClose0(session); cerr != nil {
		err = errors.Join(err, fmt.Errorf("wfp: FwpmEngineClose0: %w", cerr))
	}
	return list, err
}

// connectBlockCounts — число фильтров блокировки на ALE connect по provider (нулевой GUID — без provider), без своих.
func connectBlockCounts(session uintptr) (map[windows.GUID]int, error) {
	var h uintptr
	if err := fwpmFilterCreateEnumHandle0(session, 0, &h); err != nil {
		return nil, fmt.Errorf("wfp: FwpmFilterCreateEnumHandle0: %w", err)
	}
	counts := map[windows.GUID]int{}
	var enumErr error
	for {
		var entries unsafe.Pointer
		var n uint32
		if err := fwpmFilterEnum0(session, h, 256, unsafe.Pointer(&entries), &n); err != nil {
			enumErr = fmt.Errorf("wfp: FwpmFilterEnum0: %w", err)
			break
		}
		if n > 0 {
			for _, fl := range unsafe.Slice((**wtFwpmFilter0)(entries), n) {
				if fl.layerKey != cFWPM_LAYER_ALE_AUTH_CONNECT_V4 && fl.layerKey != cFWPM_LAYER_ALE_AUTH_CONNECT_V6 {
					continue
				}
				if fl.action._type != cFWP_ACTION_BLOCK || fl.subLayerKey == SublayerKey {
					continue
				}
				var key windows.GUID
				if fl.providerKey != nil {
					key = *fl.providerKey
				}
				if key == ProviderKey || isMicrosoftProvider(key) {
					continue
				}
				counts[key]++
			}
		}
		if entries != nil {
			fwpmFreeMemory0(unsafe.Pointer(&entries))
		}
		if n < 256 {
			break
		}
	}
	if err := fwpmFilterDestroyEnumHandle0(session, h); err != nil {
		enumErr = errors.Join(enumErr, fmt.Errorf("wfp: FwpmFilterDestroyEnumHandle0: %w", err))
	}
	return counts, enumErr
}

// blockerNames — имена provider по ключам. Provider не нашёлся (удалён между перечислением и запросом, или нет прав) —
// его ключ вместо имени: так видно, что фильтры есть, а чьи — не узнать.
func blockerNames(session uintptr, counts map[windows.GUID]int) []Blocker {
	byName := map[string]int{}
	for key, n := range counts {
		name := NoProvider
		if key != (windows.GUID{}) {
			name = providerName(session, key)
		}
		if microsoftName(name) {
			continue
		}
		byName[name] += n
	}
	list := make([]Blocker, 0, len(byName))
	for name, n := range byName {
		list = append(list, Blocker{Name: name, Filters: n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Filters != list[j].Filters {
			return list[i].Filters > list[j].Filters
		}
		return list[i].Name < list[j].Name
	})
	return list
}

func providerName(session uintptr, key windows.GUID) string {
	var p unsafe.Pointer
	if err := fwpmProviderGetByKey0(session, &key, unsafe.Pointer(&p)); err != nil {
		return "provider " + key.String()
	}
	defer fwpmFreeMemory0(unsafe.Pointer(&p))
	prov := (*wtFwpmProvider0)(p)
	name := ""
	if prov.displayData.name != nil {
		name = strings.TrimSpace(windows.UTF16PtrToString(prov.displayData.name))
	}
	if name == "" {
		return "provider " + key.String()
	}
	return name
}

func isMicrosoftProvider(key windows.GUID) bool {
	for _, k := range microsoftProviders {
		if key == k {
			return true
		}
	}
	return false
}
