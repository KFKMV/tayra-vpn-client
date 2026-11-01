package blockcheck

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"

	"github.com/kfkmv/android-vpn-client/core/coreerr"
)

func ms(d time.Duration) *int64 {
	v := d.Milliseconds()
	return &v
}

func n64(v int64) *int64 { return &v }

// tcp — проверка 1: TCP-соединение с IP и портом входа.
func (r *runner) tcp(ctx context.Context) Check {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	start := time.Now()
	c, err := r.env.DialTCP(ctx, r.t.Server)
	if err != nil {
		res, detail := r.classify(err)
		return Check{Result: res, Ms: ms(time.Since(start)), Detail: detail}
	}
	c.Close() //nolint:errcheck // соединение проверки ничего не передало; ошибка закрытия на итог не влияет
	return Check{Result: ResultOK, Ms: ms(time.Since(start))}
}

// hello — ClientHello с именем sni к addr (TCP или QUIC) и рукопожатие с проверкой сертификата по этому имени.
// Итог: ok — рукопожатие прошло; tls_error — сервер ответил (предупреждение TLS, сертификат не на это имя);
// reset — обрыв (RST, закрытие без ответа); timeout — ответа нет за срок. bytes — сколько пришло от сервера.
func (r *runner) hello(ctx context.Context, addr netip.AddrPort, sni string, overQUIC bool) Check {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	conf := &tls.Config{ServerName: sni, RootCAs: r.env.RootCAs, MinVersion: tls.VersionTLS12}
	if len(r.t.ALPN) > 0 && addr == r.t.Server {
		conf.NextProtos = r.t.ALPN
	}
	start := time.Now()
	if overQUIC {
		return r.helloQUIC(ctx, addr, conf, start)
	}
	raw, err := r.env.DialTCP(ctx, addr)
	if err != nil {
		res, detail := r.classify(err)
		return Check{Result: res, Ms: ms(time.Since(start)), Detail: detail}
	}
	c := &countingConn{Conn: raw}
	defer c.Close() //nolint:errcheck // соединение проверки; ошибка закрытия на итог не влияет
	if dl, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(dl); err != nil {
			return Check{Result: ResultReset, Ms: ms(time.Since(start)), Detail: "deadline_unset"}
		}
	}
	tc := tls.Client(c, conf)
	err = tc.HandshakeContext(ctx)
	out := Check{Ms: ms(time.Since(start)), Bytes: n64(c.read.Load())}
	if err != nil {
		out.Result, out.Detail = r.classify(err)
		return out
	}
	out.Result = ResultOK
	return out
}

func (r *runner) helloQUIC(ctx context.Context, addr netip.AddrPort, conf *tls.Config, start time.Time) Check {
	if len(conf.NextProtos) == 0 {
		conf.NextProtos = []string{"h3"} // QUIC требует ALPN; h3 — как у Hysteria2 и HTTP/3
	}
	pc, err := r.env.ListenUDP(ctx, addr)
	if err != nil {
		res, detail := r.classify(err)
		return Check{Result: res, Ms: ms(time.Since(start)), Detail: detail}
	}
	defer pc.Close() //nolint:errcheck // сокет проверки; ошибка закрытия на итог не влияет
	qc, err := quic.Dial(ctx, pc, net.UDPAddrFromAddrPort(addr), conf, &quic.Config{HandshakeIdleTimeout: r.timeout})
	out := Check{Ms: ms(time.Since(start))}
	if err != nil {
		out.Result, out.Detail = r.classify(err)
		return out
	}
	qc.CloseWithError(0, "") //nolint:errcheck // рукопожатие уже прошло; закрытие соединения проверки на итог не влияет
	out.Result = ResultOK
	return out
}

// transfer — проверка 6: передача данных через сам вход. ms — до первого байта тела, bytes — сколько тела пришло.
// Ответ начался, но данных нет StallMillis или срок вышел посреди тела — frozen («заморозка» после первых
// килобайт, замедление по шаблону трафика); всё тело — ok.
func (r *runner) transfer(ctx context.Context) Check {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(r.o.TransferTimeoutMillis)*time.Millisecond)
	defer cancel()
	start := time.Now()
	resp, err := r.env.Transfer(ctx, r.o.TransferURL)
	if errors.Is(err, ErrNoTransfer) {
		return skipped(0, "no_transfer")
	}
	if err != nil {
		res, detail := r.classify(err)
		return Check{Result: res, Ms: ms(time.Since(start)), Detail: detail}
	}
	defer resp.Body.Close() //nolint:errcheck // тело прочитано или проверка уже закончена; закрытие на итог не влияет
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Данные идут, но адрес проверки отдал не тело нужного размера: о замедлении судить нельзя.
		return Check{Result: ResultSkipped, Ms: ms(time.Since(start)), Detail: "http_" + strconv.Itoa(resp.StatusCode)}
	}
	var got, first, last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 16<<10)
		for {
			k, err := resp.Body.Read(buf)
			if k > 0 {
				now := time.Now()
				if got.Add(int64(k)) == int64(k) {
					first.Store(now.Sub(start).Milliseconds())
				}
				last.Store(now.UnixNano())
			}
			if got.Load() >= r.o.TransferBytes {
				done <- nil
				return
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	stall := time.Duration(r.o.StallMillis) * time.Millisecond
	tick := time.NewTicker(stall / 4)
	defer tick.Stop()
	result := func(res, detail string) Check {
		c := Check{Result: res, Bytes: n64(got.Load()), Detail: detail}
		if got.Load() > 0 {
			c.Ms = n64(first.Load())
		}
		return c
	}
	for {
		select {
		case err := <-done:
			switch {
			case err == nil || errors.Is(err, io.EOF):
				return result(ResultOK, "")
			default:
				res, detail := r.classify(err)
				return result(res, detail)
			}
		case <-tick.C:
			if time.Since(time.Unix(0, last.Load())) >= stall {
				cancel()
				return result(ResultFrozen, "stall")
			}
		case <-ctx.Done():
			return result(ResultFrozen, "slow")
		}
	}
}

// countingConn — сколько байт пришло от сервера во время рукопожатия (поле bytes проверки).
type countingConn struct {
	net.Conn
	read atomic.Int64
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

// classify — итог и подробность по ошибке соединения или рукопожатия. Подробности — закрытый список без адресов:
// alert_<номер> (предупреждение TLS от сервера), cert (сертификат не на это имя или не доверен), quic_crypto_<номер>,
// quic_remote, stateless_reset, rst, refused, eof, deadline, unreachable, other. protect_failed — ошибка всего
// набора проверок (fail), а не итог одной.
func (r *runner) classify(err error) (string, string) {
	if coreerr.Code(err) == coreerr.ProtectFailed {
		r.fail(err)
		return ResultSkipped, "protect_failed"
	}
	var cert *tls.CertificateVerificationError
	var op *net.OpError
	var te *quic.TransportError
	var hs *quic.HandshakeTimeoutError
	var idle *quic.IdleTimeoutError
	var sr *quic.StatelessResetError
	switch {
	case errors.As(err, &cert):
		return ResultTLSError, "cert"
	case errors.As(err, &te):
		if te.ErrorCode.IsCryptoError() {
			return ResultTLSError, "quic_crypto_" + strconv.Itoa(int(te.ErrorCode-0x100))
		}
		if te.Remote {
			return ResultTLSError, "quic_remote"
		}
		return ResultReset, "quic_local"
	case errors.As(err, &hs), errors.As(err, &idle):
		return ResultTimeout, "quic_timeout"
	case errors.As(err, &sr):
		return ResultReset, "stateless_reset"
	case errors.As(err, &op) && op.Op == "remote error":
		// Предупреждение TLS от сервера (crypto/tls: «remote error: tls: …»): ответ ноды, не обрыв.
		return ResultTLSError, "alert_" + alertNumber(op.Err)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), isTimeout(err):
		return ResultTimeout, "deadline"
	case isAny(err, resetErrnos):
		return ResultReset, "rst"
	case isAny(err, refusedErrnos):
		return ResultReset, "refused"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ResultReset, "eof"
	case isAny(err, unreachableErrnos):
		return ResultReset, "unreachable"
	case errors.Is(err, context.Canceled):
		return ResultTimeout, "canceled"
	}
	return ResultReset, "other"
}

// isAny — в цепочке err есть одна из ошибок системы targets (errno_*.go: свои наборы для Unix и Windows).
func isAny(err error, targets []error) bool {
	for _, t := range targets {
		if errors.Is(err, t) {
			return true
		}
	}
	return false
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// alertNumber — номер предупреждения TLS (tls.AlertError с Go 1.21; тип alert crypto/tls закрыт — по тексту).
func alertNumber(err error) string {
	var a tls.AlertError
	if errors.As(err, &a) {
		return strconv.Itoa(int(a))
	}
	// Текст закрытого типа alert: «tls: unrecognized name» и т. п. — номер по известным именам.
	s := err.Error()
	for n, name := range alertNames {
		if strings.HasSuffix(s, name) {
			return strconv.Itoa(n)
		}
	}
	return "unknown"
}

// alertNames — предупреждения TLS, которые серверы шлют на отказ по имени (RFC 8446, 6.2), как их пишет crypto/tls.
var alertNames = map[int]string{
	40:  "handshake failure",
	42:  "bad certificate",
	47:  "illegal parameter",
	70:  "protocol version not supported",
	80:  "internal error",
	112: "unrecognized name",
	120: "no application protocol",
}

// Label — случайная метка DNS для проверок 3–5: 10 знаков [a-z0-9] из crypto/rand (как метки имён панели: ничего
// не говорит о ноде и не повторяется между проверками).
func Label() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand на Linux и Android не отказывает (getrandom); если всё же — проверка с этим именем не имеет
		// смысла, а паника видна в журнале с местом (recoverTo в core/mobile).
		panic("blockcheck: crypto/rand: " + err.Error())
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// SplitPanelName — имя входа от панели «<случайная>.<метка ноды>.<зона>» (VPN-system docs/02, «TLS-входы от
// панели»): метка ноды и зона (не меньше двух меток). ok false — имя другой формы.
func SplitPanelName(name string) (label, zone string, ok bool) {
	parts := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	if len(parts) < 4 {
		return "", "", false
	}
	for _, p := range parts {
		if p == "" || strings.Contains(p, "*") {
			return "", "", false
		}
	}
	return parts[1], strings.Join(parts[2:], "."), true
}
