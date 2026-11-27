//go:build !windows

package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/kfkmv/android-vpn-client/core/blockcheck"
	"github.com/kfkmv/android-vpn-client/core/coreerr"
	"github.com/kfkmv/android-vpn-client/core/nativev1"
	"github.com/kfkmv/android-vpn-client/core/redact"
	"github.com/kfkmv/android-vpn-client/core/tunnel"
)

// Platform — что ядру даёт служба TayraVpnService (Kotlin реализует этот интерфейс).
type Platform interface {
	// Protect — VpnService.protect(fd): сокет движка идёт мимо TUN. false — соединение не открывается.
	Protect(fd int32) bool
	// Resolve — адреса имени host через DNS текущей сети телефона, мимо туннеля (Network.getAllByName), через
	// запятую. Ошибка — исключение Kotlin; Go получает его текст.
	Resolve(host string) (string, error)
	// Log — строка журнала службы: level — debug, info, warn, error. Адресов, ключей и UUID в строках нет (redact).
	Log(level, message string)
	// ConnectionOwner — пакеты приложения-владельца соединения из TUN через запятую (ConnectivityManager
	// .getConnectionOwnerUid, PackageManager.getPackagesForUid): ipProtocol — 6 (TCP) или 17 (UDP), source — адрес на
	// стороне TUN. Не нашёлся — исключение Kotlin. Ядро зовёт его только при «Без интернета» и приложениях «напрямую через
	// Tayra» (engine.OwnerFinder).
	ConnectionOwner(ipProtocol int32, sourceAddress string, sourcePort int32, destinationAddress string, destinationPort int32) (string, error)
}

// platform — Platform службы как tunnel.Platform.
type platform struct{ p Platform }

// Protect — дескриптор из syscall.RawConn.Control (uintptr) службе Kotlin как int32: дескрипторы файлов Android —
// небольшие неотрицательные числа (предел RLIMIT_NOFILE много меньше 2^31), сужение их не меняет.
func (p platform) Protect(fd uintptr) bool { return p.p.Protect(int32(fd)) }

func (p platform) Log(level, message string) { p.p.Log(level, message) }

// ConnectionOwner — engine.OwnerFinder через службу: пакеты через запятую; пусто — ошибка.
func (p platform) ConnectionOwner(network string, source, destination netip.AddrPort) ([]string, error) {
	proto := map[string]int32{"tcp": 6, "udp": 17}[network]
	if proto == 0 {
		return nil, fmt.Errorf("connection owner: network %q", network)
	}
	s, err := p.p.ConnectionOwner(proto, source.Addr().String(), int32(source.Port()), destination.Addr().String(), int32(destination.Port()))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("connection owner: no packages")
	}
	return out, nil
}

// Resolve — Kotlin не знает контекста Go: ожидание ограничивает tunnel.ResolveTimeout на стороне Go (ответ после
// срока отбрасывается), а служба держит свой срок DNS (docs/07-configuration.md).
func (p platform) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	type answer struct {
		s   string
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		s, err := p.p.Resolve(host)
		ch <- answer{s, err}
	}()
	var a answer
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("resolve: %w", ctx.Err())
	case a = <-ch:
	}
	if a.err != nil {
		return nil, a.err
	}
	var out []netip.Addr
	for _, s := range strings.Split(a.s, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("resolve: platform returned a bad address")
		}
		out = append(out, ip)
	}
	return out, nil
}

// TunPlan — JSON-план TUN (tunnel.TunPlan) для VpnService.Builder: адреса, DNS, MTU, маршруты для Android 13+ и
// для 10–12, приложения. Служба строит TUN по нему до Start.
func TunPlan(feed []byte) (string, error) {
	f, err := nativev1.Parse(feed)
	if err != nil {
		return "", err
	}
	p, err := tunnel.Plan(f)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("encode tun plan: %w", err)
	}
	return string(b), nil
}

// Tunnel — работающий туннель (tunnel.Tunnel) для службы.
type Tunnel struct {
	t *tunnel.Tunnel
}

// Start — запустить туннель на дескрипторе TUN fd (ParcelFileDescriptor.getFd(); служба держит его открытым до
// Close и закрывает сама). options — JSON tunnel.Options, строго: незнакомое поле — ошибка (опечатка службы не
// превращается в значение по умолчанию). Ошибка — исключение с кодом в начале текста (docs/05-errors.md).
func Start(fd int32, feed []byte, options string, p Platform) (t *Tunnel, err error) {
	defer recoverTo(&err, "start")
	if p == nil {
		return nil, coreerr.New(coreerr.TunnelOptionsInvalid, "no platform")
	}
	var o tunnel.Options
	d := json.NewDecoder(bytes.NewReader([]byte(options)))
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil {
		return nil, coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "start options")
	}
	tn, err := tunnel.Start(context.Background(), int(fd), feed, o, platform{p})
	if err != nil {
		return nil, err
	}
	return &Tunnel{t: tn}, nil
}

// Select — сменить вход (ключ «нода/id») без закрытия TUN.
func (t *Tunnel) Select(endpoint string) (err error) {
	defer recoverTo(&err, "select")
	return t.t.Select(endpoint)
}

// Probe — замер входа реальным HTTP-запросом через него; ответ — JSON tunnel.ProbeResult (millis, status, bytes).
// Адрес и срок — параметры службы (docs/07-configuration.md: адрес замера, срок замера).
func (t *Tunnel) Probe(endpoint, url string, timeoutMillis int32) (out string, err error) {
	defer recoverTo(&err, "probe")
	r, err := t.t.Probe(context.Background(), endpoint, url, time.Duration(timeoutMillis)*time.Millisecond)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("encode probe result: %w", err)
	}
	return string(b), nil
}

// BlockCheck — проверки блокировки входа endpoint 1–6 мимо туннеля (сокеты — через Platform.Protect, DNS — сеть
// телефона) и вывод: JSON tunnel.BlockCheckResult (класс, шесть проверок, вывод, DNS имени входа, ключи входов,
// которых касается вывод). Адресов, имён и ключей в ответе нет. options — JSON blockcheck.Options строго: незнакомое
// поле — ошибка (значения по умолчанию — у службы, docs/07-configuration.md, «Проверки блокировок»). Долгий вызов
// (до срока проверок 1–5 плюс срок нейтральных и проверки 6): служба зовёт его на своём потоке.
func (t *Tunnel) BlockCheck(endpoint, options string) (out string, err error) {
	defer recoverTo(&err, "block check")
	var o blockcheck.Options
	d := json.NewDecoder(bytes.NewReader([]byte(options)))
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil {
		return "", coreerr.Wrap(coreerr.TunnelOptionsInvalid, err, "block check options")
	}
	if err := o.Validate(); err != nil {
		return "", err
	}
	if t == nil || t.t == nil {
		return "", coreerr.New(coreerr.TunnelClosed, "no tunnel")
	}
	r, err := t.t.BlockCheck(context.Background(), endpoint, o)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("encode block check result: %w", err)
	}
	return string(b), nil
}

// Status — JSON tunnel.Status: выбранный вход, IPv6, все входы со статусом (без адресов и ключей).
func (t *Tunnel) Status() (out string, err error) {
	defer recoverTo(&err, "status")
	b, err := json.Marshal(t.t.Status())
	if err != nil {
		return "", fmt.Errorf("encode status: %w", err)
	}
	return string(b), nil
}

// SetNetwork — сеть телефона сменилась: имя и индекс интерфейса, тип (wifi, cellular, ethernet, other). Ядро заново
// проверяет IPv6 новой сети и при смене шлюза IPv6 перезапускает sing-box на той же копии TUN (tunnel.Tunnel.SetNetwork);
// ошибка — служба поднимает ядро заново (replaceTunnel).
func (t *Tunnel) SetNetwork(name string, index int32, kind string) (err error) {
	defer recoverTo(&err, "set network")
	return t.t.SetNetwork(tunnel.NetworkOptions{Name: name, Index: int(index), Type: kind})
}

// Close — остановить движки. TUN закрывает служба.
func (t *Tunnel) Close() (err error) {
	defer recoverTo(&err, "close")
	return t.t.Close()
}

// recoverTo — паника внутри ядра не роняет процесс :vpn молча: она становится ошибкой с местом (стек — без адресов,
// через redact) и доходит до службы исключением, служба пишет её в журнал.
func recoverTo(err *error, where string) {
	if r := recover(); r != nil {
		*err = coreerr.New(coreerr.InternalError, "panic in %s: %s\n%s", where, redact.Line(fmt.Sprint(r)),
			redact.Line(string(debug.Stack())))
	}
}
