//go:build windows

package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Постоянные ключи объектов WFP службы: по ним служба после перезапуска находит свои фильтры (State), снимает (Remove) и
// заменяет (Apply). Тест подменяет их своими, чтобы не задеть объекты службы на той же машине.
var (
	ProviderKey = windows.GUID{Data1: 0xfed89b25, Data2: 0xdfae, Data3: 0x445d, Data4: [8]byte{0xac, 0x76, 0x6a, 0x71, 0xbf, 0xd4, 0x1c, 0xe4}}
	SublayerKey = windows.GUID{Data1: 0x2c596838, Data2: 0xee77, Data3: 0x41dc, Data4: [8]byte{0xab, 0xdb, 0x6c, 0xf6, 0x0d, 0x2f, 0xd5, 0xfe}}
	// displayName — имя provider, sublayer и фильтров (видно в netsh wfp show filters).
	displayName = "Tayra VPN kill switch"
)

// Веса фильтров внутри своего sublayer (вес sublayer — наибольший, 0xFFFF): срабатывает фильтр с наибольшим весом.
const (
	// weightService — сокеты службы к входам нод, DNS имён нод (и всё, если в ленте есть правила direct).
	weightService = 15
	// weightTun — всё через адаптер TUN.
	weightTun = 14
	// weightBlockDNS — DNS (53, 853) мимо TUN закрыт: и к DNS локальной сети, и к любому другому.
	weightBlockDNS = 13
	// weightLocal — loopback, DHCP, NDP, локальная сеть (lan_bypass), сети tun_exclude.
	weightLocal = 12
	// weightBlockAll — всё остальное IPv4 и IPv6.
	weightBlockAll = 0
)

// Rules — что разрешено, пока kill switch стоит. Всё, что здесь не названо, мимо TUN закрыто.
type Rules struct {
	// TunLUID — LUID адаптера TUN; 0 — туннеля нет (kill switch держит без него: интернет закрыт).
	TunLUID uint64
	// Nodes — адреса входов нод: к ним (TCP и UDP, любой порт) мимо TUN пускаются только сокеты службы.
	Nodes []netip.Addr
	// ServiceAnywhere — сокеты службы пускаются мимо TUN куда угодно: в ленте есть правила «мимо VPN» (direct) для сайтов
	// или final direct — такие соединения открывает sing-box службы, а не программа пользователя.
	ServiceAnywhere bool
	// LAN — локальная сеть мимо TUN (настройка устройства lan_bypass): частные сети PrivateNets.
	LAN bool
	// Exclude — сети tun_exclude ленты (мимо VPN по настройкам устройства): мимо TUN для всех программ.
	Exclude []netip.Prefix
}

// PrivateNets — частные и служебные сети «Доступа к локальной сети без VPN» (те же, что singbox.PrivateNets; список
// здесь свой, чтобы пакет WFP не тянул ядро).
var PrivateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// Коды FWP_E_* (fwpmu.h), которые различает служба.
const (
	errFilterNotFound   = syscall.Errno(0x80320003)
	errProviderNotFound = syscall.Errno(0x80320005)
	errSublayerNotFound = syscall.Errno(0x80320007)
)

// errDryRun — транзакция тестового прогона отменена (Firewall.dry).
var errDryRun = errors.New("wfp: dry run, transaction aborted")

// Firewall — сессия WFP службы (нединамическая: объекты не уходят вместе с ней).
type Firewall struct {
	session uintptr
	app     *wtFwpByteBlob
	sd      *windows.SECURITY_DESCRIPTOR
	// dry — транзакции отменяются вместо фиксации (только тесты: WFP проверяет каждый фильтр при добавлении, а сеть машины
	// не меняется).
	dry bool
	// Who — чьи сокеты пускаются к нодам: «app id» — по пути tayra-service.exe; «app id and service sid» — ещё и по SID
	// службы (NT SERVICE\TayraVpn), как у wireguard-windows: другой процесс из того же файла (--console) не подходит.
	Who string
}

// Open — сессия WFP; exe — исполняемый файл, чьим сокетам разрешены входы нод (служба — свой os.Executable()).
func Open(exe string) (*Firewall, error) {
	dd, err := displayData("Tayra VPN", "kill switch session (not dynamic: filters stay after the session closes)")
	if err != nil {
		return nil, err
	}
	s := wtFwpmSession0{displayData: *dd, txnWaitTimeoutInMSec: 30000}
	f := &Firewall{}
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &s, unsafe.Pointer(&f.session)); err != nil {
		return nil, fmt.Errorf("wfp: FwpmEngineOpen0: %w", err)
	}
	long, err := longPath(exe)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	p, err := windows.UTF16PtrFromString(long)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err := fwpmGetAppIdFromFileName0(p, unsafe.Pointer(&f.app)); err != nil {
		return nil, errors.Join(fmt.Errorf("wfp: app id of %s: %w", exe, err), f.Close())
	}
	// Нет SID службы в токене (--console, тесты) — условие только по app id; причина — в Who (служба пишет его в журнал
	// при открытии сессии), а не теряется.
	if sd, err := serviceSecurityDescriptor(); err != nil {
		f.Who = "app id (no service sid: " + err.Error() + ")"
	} else {
		f.sd, f.Who = sd, "app id and service sid"
	}
	return f, nil
}

// Close — закрыть сессию. Фильтры остаются (сессия нединамическая): снимает их только Remove.
func (f *Firewall) Close() error {
	if f.app != nil {
		fwpmFreeMemory0(unsafe.Pointer(&f.app))
		f.app = nil
	}
	if f.session == 0 {
		return nil
	}
	err := fwpmEngineClose0(f.session)
	f.session = 0
	if err != nil {
		return fmt.Errorf("wfp: FwpmEngineClose0: %w", err)
	}
	return nil
}

// State — стоят ли объекты службы (provider) и сколько её фильтров.
func (f *Firewall) State() (installed bool, filters int, err error) {
	var p unsafe.Pointer
	switch err := fwpmProviderGetByKey0(f.session, &ProviderKey, unsafe.Pointer(&p)); {
	case err == nil:
		fwpmFreeMemory0(unsafe.Pointer(&p))
		installed = true
	case errors.Is(err, errProviderNotFound):
	default:
		return false, 0, fmt.Errorf("wfp: FwpmProviderGetByKey0: %w", err)
	}
	ids, err := f.ownFilters()
	return installed, len(ids), err
}

// Apply — поставить kill switch по правилам r одной транзакцией: прежние фильтры службы снимаются и новые ставятся
// вместе, окна без фильтров нет. Ответ — сколько фильтров стоит.
func (f *Firewall) Apply(r Rules) (int, error) {
	ids, err := f.ownFilters()
	if err != nil {
		return 0, err
	}
	n := 0
	err = f.transaction(func() error {
		for _, id := range ids {
			if err := fwpmFilterDeleteById0(f.session, id); err != nil && !errors.Is(err, errFilterNotFound) {
				return fmt.Errorf("wfp: delete filter %d: %w", id, err)
			}
		}
		if err := f.ensureObjects(); err != nil {
			return err
		}
		b := &builder{f: f}
		f.rules(b, r)
		n = b.n
		return b.err
	})
	return n, err
}

// Remove — снять kill switch: фильтры, sublayer и provider службы одной транзакцией. Ничего не стоит — не ошибка.
func (f *Firewall) Remove() error {
	ids, err := f.ownFilters()
	if err != nil {
		return err
	}
	return f.transaction(func() error {
		for _, id := range ids {
			if err := fwpmFilterDeleteById0(f.session, id); err != nil && !errors.Is(err, errFilterNotFound) {
				return fmt.Errorf("wfp: delete filter %d: %w", id, err)
			}
		}
		if err := fwpmSubLayerDeleteByKey0(f.session, &SublayerKey); err != nil && !errors.Is(err, errSublayerNotFound) {
			return fmt.Errorf("wfp: delete sublayer: %w", err)
		}
		if err := fwpmProviderDeleteByKey0(f.session, &ProviderKey); err != nil && !errors.Is(err, errProviderNotFound) {
			return fmt.Errorf("wfp: delete provider: %w", err)
		}
		return nil
	})
}

func (f *Firewall) transaction(op func() error) error {
	if err := fwpmTransactionBegin0(f.session, 0); err != nil {
		return fmt.Errorf("wfp: FwpmTransactionBegin0: %w", err)
	}
	if err := op(); err != nil || f.dry {
		if err == nil {
			err = errDryRun
		}
		if aerr := fwpmTransactionAbort0(f.session); aerr != nil {
			return errors.Join(err, fmt.Errorf("wfp: FwpmTransactionAbort0: %w", aerr))
		}
		return err
	}
	if err := fwpmTransactionCommit0(f.session); err != nil {
		if aerr := fwpmTransactionAbort0(f.session); aerr != nil {
			return errors.Join(fmt.Errorf("wfp: FwpmTransactionCommit0: %w", err), fmt.Errorf("wfp: FwpmTransactionAbort0: %w", aerr))
		}
		return fmt.Errorf("wfp: FwpmTransactionCommit0: %w", err)
	}
	return nil
}

// ensureObjects — provider и sublayer службы (без флага PERSISTENT: после перезагрузки Windows их нет). Уже стоят —
// остаются.
func (f *Firewall) ensureObjects() error {
	var p unsafe.Pointer
	switch err := fwpmProviderGetByKey0(f.session, &ProviderKey, unsafe.Pointer(&p)); {
	case err == nil:
		fwpmFreeMemory0(unsafe.Pointer(&p))
	case errors.Is(err, errProviderNotFound):
		dd, err := displayData(displayName, "provider of the Tayra VPN service")
		if err != nil {
			return err
		}
		if err := fwpmProviderAdd0(f.session, &wtFwpmProvider0{providerKey: ProviderKey, displayData: *dd}, 0); err != nil {
			return fmt.Errorf("wfp: add provider: %w", err)
		}
	default:
		return fmt.Errorf("wfp: FwpmProviderGetByKey0: %w", err)
	}
	switch err := fwpmSubLayerGetByKey0(f.session, &SublayerKey, unsafe.Pointer(&p)); {
	case err == nil:
		fwpmFreeMemory0(unsafe.Pointer(&p))
	case errors.Is(err, errSublayerNotFound):
		dd, err := displayData(displayName, "permit and block filters of the Tayra VPN service")
		if err != nil {
			return err
		}
		sl := wtFwpmSublayer0{subLayerKey: SublayerKey, displayData: *dd, providerKey: &ProviderKey, weight: ^uint16(0)}
		if err := fwpmSubLayerAdd0(f.session, &sl, 0); err != nil {
			return fmt.Errorf("wfp: add sublayer: %w", err)
		}
	default:
		return fmt.Errorf("wfp: FwpmSubLayerGetByKey0: %w", err)
	}
	return nil
}

// ownFilters — номера фильтров службы: перечисление всех фильтров системы, отбор по sublayer и provider службы.
func (f *Firewall) ownFilters() ([]uint64, error) {
	var h uintptr
	if err := fwpmFilterCreateEnumHandle0(f.session, 0, &h); err != nil {
		return nil, fmt.Errorf("wfp: FwpmFilterCreateEnumHandle0: %w", err)
	}
	var ids []uint64
	var enumErr error
	for {
		var entries unsafe.Pointer
		var n uint32
		if err := fwpmFilterEnum0(f.session, h, 256, unsafe.Pointer(&entries), &n); err != nil {
			enumErr = fmt.Errorf("wfp: FwpmFilterEnum0: %w", err)
			break
		}
		if n > 0 {
			for _, fl := range unsafe.Slice((**wtFwpmFilter0)(entries), n) {
				if fl.subLayerKey == SublayerKey || (fl.providerKey != nil && *fl.providerKey == ProviderKey) {
					ids = append(ids, fl.filterID)
				}
			}
		}
		if entries != nil {
			fwpmFreeMemory0(unsafe.Pointer(&entries))
		}
		if n < 256 {
			break
		}
	}
	if err := fwpmFilterDestroyEnumHandle0(f.session, h); err != nil {
		enumErr = errors.Join(enumErr, fmt.Errorf("wfp: FwpmFilterDestroyEnumHandle0: %w", err))
	}
	return ids, enumErr
}

var (
	layersAll = []windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V4, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
		cFWPM_LAYER_ALE_AUTH_CONNECT_V6, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}
	layers4 = []windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V4, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}
	layers6 = []windows.GUID{cFWPM_LAYER_ALE_AUTH_CONNECT_V6, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}
)

// rules — фильтры kill switch (по образцу wireguard-windows rules.go; веса — weight*).
func (f *Firewall) rules(b *builder, r Rules) {
	// Сокеты службы: к входам нод, DNS имён нод (порт 53; tunnel.Platform.Resolve — сеть мимо TUN) и, при правилах
	// direct ленты, куда угодно. FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT — как у wireguard-windows: блок другого sublayer
	// это разрешение не отменяет.
	svc := f.serviceConds(b)
	if r.ServiceAnywhere {
		b.add("permit the tayra service outside the tunnel (direct rules of the feed)", layersAll, svc, true, weightService, true)
	} else {
		var v4, v6 []wtFwpmFilterCondition0
		for _, a := range r.Nodes {
			c := b.remote(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			if a.Unmap().Is4() {
				v4 = append(v4, c)
			} else {
				v6 = append(v6, c)
			}
		}
		if len(v4) > 0 {
			b.add("permit the tayra service to the node endpoints (IPv4)", layers4, append(slicesClone(svc), v4...), true, weightService, true)
		}
		if len(v6) > 0 {
			b.add("permit the tayra service to the node endpoints (IPv6)", layers6, append(slicesClone(svc), v6...), true, weightService, true)
		}
		dns := append(slicesClone(svc), b.u16(cFWPM_CONDITION_IP_REMOTE_PORT, 53), b.proto(cIPPROTO_UDP), b.proto(cIPPROTO_TCP))
		b.add("permit dns of the tayra service for node names", layersAll, dns, true, weightService, true)
	}
	if r.TunLUID != 0 {
		luid := new(uint64)
		*luid = r.TunLUID
		b.keep(luid)
		c := wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_LOCAL_INTERFACE, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_UINT64, value: uintptr(unsafe.Pointer(luid))}}
		b.add("permit traffic on the tayra tun", layersAll, []wtFwpmFilterCondition0{c}, true, weightTun, false)
	}
	// DNS мимо TUN (и DNS-over-TLS, 853) закрыт всем — и серверу DNS локальной сети при lan_bypass: иначе Windows
	// спрашивала бы имена параллельно у DNS сети («smart multi-homed name resolution») мимо туннеля.
	b.add("block dns outside the tunnel", layersAll, []wtFwpmFilterCondition0{b.u16(cFWPM_CONDITION_IP_REMOTE_PORT, 53),
		b.u16(cFWPM_CONDITION_IP_REMOTE_PORT, 853), b.proto(cIPPROTO_UDP), b.proto(cIPPROTO_TCP)}, false, weightBlockDNS, false)
	loop := wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_FLAGS, matchType: cFWP_MATCH_FLAGS_ALL_SET,
		conditionValue: wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(cFWP_CONDITION_FLAG_IS_LOOPBACK)}}
	b.add("permit loopback", layersAll, []wtFwpmFilterCondition0{loop}, true, weightLocal, false)
	f.dhcpNdp(b)
	var nets []netip.Prefix
	if r.LAN {
		nets = append(nets, PrivateNets...)
	}
	nets = append(nets, r.Exclude...)
	var v4, v6 []wtFwpmFilterCondition0
	for _, p := range nets {
		if p.Addr().Unmap().Is4() {
			v4 = append(v4, b.remote(netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), 32)).Masked()))
		} else {
			v6 = append(v6, b.remote(p.Masked()))
		}
	}
	if len(v4) > 0 {
		b.add("permit the local network and the excluded networks (IPv4)", layers4, v4, true, weightLocal, false)
	}
	if len(v6) > 0 {
		b.add("permit the local network and the excluded networks (IPv6)", layers6, v6, true, weightLocal, false)
	}
	b.add("block everything else", layersAll, nil, false, weightBlockAll, false)
}

// dhcpNdp — DHCP (IPv4, IPv6) и NDP: без них сеть под туннелем не получила бы адрес и соседей (как у wireguard-windows).
func (f *Firewall) dhcpNdp(b *builder) {
	udp := b.proto(cIPPROTO_UDP)
	b.add("permit dhcp (IPv4)", layers4, []wtFwpmFilterCondition0{udp, b.u16(cFWPM_CONDITION_IP_LOCAL_PORT, 68),
		b.u16(cFWPM_CONDITION_IP_REMOTE_PORT, 67)}, true, weightLocal, false)
	linkLocal := netip.MustParsePrefix("fe80::/10")
	b.add("permit dhcp (IPv6)", layers6, []wtFwpmFilterCondition0{udp, b.u16(cFWPM_CONDITION_IP_LOCAL_PORT, 546),
		b.u16(cFWPM_CONDITION_IP_REMOTE_PORT, 547), b.local(linkLocal)}, true, weightLocal, false)
	icmp6 := b.proto(cIPPROTO_ICMPV6)
	code0 := b.u16(cFWPM_CONDITION_ICMP_CODE, 0)
	for _, t := range []uint16{133, 134, 135, 136, 137} {
		b.add(fmt.Sprintf("permit ndp type %d", t), layers6, []wtFwpmFilterCondition0{icmp6, b.u16(cFWPM_CONDITION_ICMP_TYPE, t), code0},
			true, weightLocal, false)
	}
}

// serviceConds — условия «сокет службы»: app id файла и, если есть, SID службы.
func (f *Firewall) serviceConds(b *builder) []wtFwpmFilterCondition0 {
	c := []wtFwpmFilterCondition0{{fieldKey: cFWPM_CONDITION_ALE_APP_ID, matchType: cFWP_MATCH_EQUAL,
		conditionValue: wtFwpConditionValue0{_type: cFWP_BYTE_BLOB_TYPE, value: uintptr(unsafe.Pointer(f.app))}}}
	if f.sd != nil {
		blob := &wtFwpByteBlob{size: f.sd.Length(), data: (*byte)(unsafe.Pointer(f.sd))}
		b.keep(blob)
		c = append(c, wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_ALE_USER_ID, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_SECURITY_DESCRIPTOR_TYPE, value: uintptr(unsafe.Pointer(blob))}})
	}
	return c
}

// builder — фильтры одной транзакции: память значений условий держится до конца (keep), первая ошибка — в err.
type builder struct {
	f    *Firewall
	held []any
	n    int
	err  error
}

func (b *builder) keep(v any) { b.held = append(b.held, v) }

func (b *builder) u16(key windows.GUID, v uint16) wtFwpmFilterCondition0 {
	return wtFwpmFilterCondition0{fieldKey: key, matchType: cFWP_MATCH_EQUAL, conditionValue: wtFwpConditionValue0{_type: cFWP_UINT16, value: uintptr(v)}}
}

func (b *builder) proto(p wtIPProto) wtFwpmFilterCondition0 {
	return wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_PROTOCOL, matchType: cFWP_MATCH_EQUAL,
		conditionValue: wtFwpConditionValue0{_type: cFWP_UINT8, value: uintptr(p)}}
}

func (b *builder) remote(p netip.Prefix) wtFwpmFilterCondition0 {
	return b.addr(cFWPM_CONDITION_IP_REMOTE_ADDRESS, p)
}

func (b *builder) local(p netip.Prefix) wtFwpmFilterCondition0 {
	return b.addr(cFWPM_CONDITION_IP_LOCAL_ADDRESS, p)
}

// addr — условие на адрес с маской: IPv4 — FWP_V4_ADDR_AND_MASK (адрес и маска в порядке байт хоста), IPv6 —
// FWP_V6_ADDR_AND_MASK.
func (b *builder) addr(key windows.GUID, p netip.Prefix) wtFwpmFilterCondition0 {
	c := wtFwpmFilterCondition0{fieldKey: key, matchType: cFWP_MATCH_EQUAL}
	if p.Addr().Is4() {
		a4 := p.Addr().As4()
		v := &wtFwpV4AddrAndMask{addr: binary.BigEndian.Uint32(a4[:]), mask: ^uint32(0) << (32 - p.Bits())}
		if p.Bits() == 0 {
			v.mask = 0
		}
		b.keep(v)
		c.conditionValue = wtFwpConditionValue0{_type: cFWP_V4_ADDR_MASK, value: uintptr(unsafe.Pointer(v))}
		return c
	}
	v := &wtFwpV6AddrAndMask{addr: p.Addr().As16(), prefixLength: uint8(p.Bits())}
	b.keep(v)
	c.conditionValue = wtFwpConditionValue0{_type: cFWP_V6_ADDR_MASK, value: uintptr(unsafe.Pointer(v))}
	return c
}

// add — фильтр name на каждом слое layers: разрешение (permit) или блок с весом weight.
func (b *builder) add(name string, layers []windows.GUID, conds []wtFwpmFilterCondition0, permit bool, weight uint8, hard bool) {
	if b.err != nil {
		return
	}
	dd, err := displayData(displayName, name)
	if err != nil {
		b.err = err
		return
	}
	fl := wtFwpmFilter0{displayData: *dd, providerKey: &ProviderKey, subLayerKey: SublayerKey,
		weight: wtFwpValue0{_type: cFWP_UINT8, value: uintptr(weight)}, action: wtFwpmAction0{_type: cFWP_ACTION_BLOCK}}
	if permit {
		fl.action._type = cFWP_ACTION_PERMIT
	}
	if hard {
		fl.flags = cFWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
	}
	if len(conds) > 0 {
		fl.numFilterConditions = uint32(len(conds))
		fl.filterCondition = &conds[0]
	}
	for _, l := range layers {
		fl.layerKey = l
		var id uint64
		if err := fwpmFilterAdd0(b.f.session, &fl, 0, &id); err != nil {
			b.err = fmt.Errorf("wfp: add filter %q: %w", name, err)
			return
		}
		b.n++
	}
	runtime.KeepAlive(conds)
	runtime.KeepAlive(b.held)
}

func displayData(name, description string) (*wtFwpmDisplayData0, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	d, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return nil, err
	}
	return &wtFwpmDisplayData0{name: n, description: d}, nil
}

// serviceSecurityDescriptor — дескриптор «SID службы этого процесса» (S-1-5-80-…) для условия ALE_USER_ID (как
// getCurrentProcessSecurityDescriptor wireguard-windows). Нет SID службы в токене (--console, тесты) — ошибка: условие не
// ставится, и это видно в Firewall.Who.
func serviceSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return nil, err
	}
	defer tok.Close() //nolint:errcheck // токен только читался; ошибка закрытия ничего не меняет
	gs, err := tok.GetTokenGroups()
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	for _, g := range gs.AllGroups() {
		if g.Attributes != windows.SE_GROUP_ENABLED|windows.SE_GROUP_ENABLED_BY_DEFAULT|windows.SE_GROUP_OWNER {
			continue
		}
		if !g.Sid.IsValid() || g.Sid.IdentifierAuthority() != windows.SECURITY_NT_AUTHORITY || g.Sid.SubAuthorityCount() < 6 || g.Sid.SubAuthority(0) != 80 {
			continue
		}
		sid = g.Sid
		break
	}
	if sid == nil {
		return nil, windows.ERROR_NO_SUCH_GROUP
	}
	dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{AccessPermissions: cFWP_ACTRL_MATCH_FILTER,
		AccessMode: windows.GRANT_ACCESS, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID,
			TrusteeType: windows.TRUSTEE_IS_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)}}}, nil)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, err
	}
	return sd.ToSelfRelative()
}

func slicesClone(c []wtFwpmFilterCondition0) []wtFwpmFilterCondition0 {
	return append([]wtFwpmFilterCondition0(nil), c...)
}

// InterfaceLUID — LUID интерфейса по номеру (GetIfEntry2Ex): по нему фильтр «трафик TUN».
func InterfaceLUID(index int) (uint64, error) {
	row := windows.MibIfRow2{InterfaceIndex: uint32(index)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return 0, fmt.Errorf("interface %d: GetIfEntry2Ex: %w", index, err)
	}
	return row.InterfaceLuid, nil
}

// longPath — полный путь exe без коротких имён 8.3 (RUNNER~1): app id ядро считает по длинному пути образа процесса, и
// app id из короткого пути с ним не совпадёт — фильтр по app id молча не сработает. Ошибка — наверх: без верного app id
// kill switch не ставится.
func longPath(exe string) (string, error) {
	p, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
		if err != nil {
			return "", fmt.Errorf("wfp: long path of %s: %w", exe, err)
		}
		if n <= uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}
