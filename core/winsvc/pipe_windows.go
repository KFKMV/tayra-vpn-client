//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"github.com/kfkmv/android-vpn-client/core/engine"
	"github.com/kfkmv/android-vpn-client/core/redact"
)

// PipeNames — имена каналов (CmdPipe и EventsPipe у службы; тесты берут свои, чтобы не мешать установленной службе).
type PipeNames struct {
	Cmd    string
	Events string
}

// DefaultPipes — каналы службы.
var DefaultPipes = PipeNames{Cmd: CmdPipe, Events: EventsPipe}

// maxConns — одновременных соединений на канал. Клиент один (интерфейс), он держит одно соединение событий и
// короткие соединения команд; больше — что-то не так (или локальный процесс открывает канал без конца), новое
// соединение сразу закрывается со строкой в журнале (не чаще раза в минуту), служба не тратит на них память. Память
// принятых соединений ограничена отдельно: до проверки клиента — 4 байта заголовка, после — предел метода
// (MaxRequestFrameFor) и общий бюджет RequestBudget на все соединения обоих каналов (session.go).
const maxConns = 16

// Pipes — оба канала службы с ACL PipeSDDL.
type Pipes struct {
	srv    *Server
	log    engine.Logger
	verify func(ClientIdentity) (Caller, error)

	cancel context.CancelFunc
	ls     []net.Listener
	wg     sync.WaitGroup
}

// ListenPipes — создать каналы и начать приём. Канал уже есть (служба уже работает или его занял чужой процесс) —
// ошибка: namedpipe создаёт первый экземпляр с FILE_CREATE (то же, что FILE_FLAG_FIRST_PIPE_INSTANCE), так чужой
// процесс не подменит канал службы, созданный раньше неё. Удалённые клиенты отклоняются (FILE_PIPE_REJECT_REMOTE_CLIENTS
// — флаг namedpipe для каждого экземпляра). verify — проверка клиента и кто он (ClientPolicy.Accept у службы).
func ListenPipes(srv *Server, names PipeNames, log engine.Logger, verify func(ClientIdentity) (Caller, error)) (*Pipes, error) {
	sd, err := windows.SecurityDescriptorFromString(PipeSDDL)
	if err != nil {
		return nil, fmt.Errorf("pipe security descriptor: %w", err)
	}
	cfg := namedpipe.ListenConfig{SecurityDescriptor: sd, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Pipes{srv: srv, log: log, verify: verify, cancel: cancel}
	for _, name := range []string{names.Cmd, names.Events} {
		l, err := cfg.Listen(name)
		if err != nil {
			cancel()
			return nil, errors.Join(fmt.Errorf("listen %s: %w", name, err), p.closeListeners())
		}
		p.ls = append(p.ls, l)
	}
	p.wg.Add(2)
	go p.accept(ctx, p.ls[0], "cmd", func(ctx context.Context, c Conn, v VerifyFunc) error { return srv.ServeCmd(ctx, c, v) })
	go p.accept(ctx, p.ls[1], "events", func(ctx context.Context, c Conn, v VerifyFunc) error { return srv.ServeEvents(ctx, c, v) })
	return p, nil
}

func (p *Pipes) accept(ctx context.Context, l net.Listener, which string, serve func(context.Context, Conn, VerifyFunc) error) {
	defer p.wg.Done()
	sem := make(chan struct{}, maxConns)
	var lastBusy time.Time
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Сбой приёма (не закрытие): строка журнала и пауза, чтобы повторяющийся сбой не крутил цикл.
			p.log.Log(engine.LevelError, fmt.Sprintf("ipc %s: accept: %v", which, err))
			time.Sleep(time.Second)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			if time.Since(lastBusy) > time.Minute {
				lastBusy = time.Now()
				p.log.Log(engine.LevelWarn, fmt.Sprintf("ipc %s: %d connections already open, a new one is closed", which, maxConns))
			}
			if err := c.Close(); err != nil {
				p.log.Log(engine.LevelDebug, fmt.Sprintf("ipc %s: close extra connection: %v", which, err))
			}
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					p.log.Log(engine.LevelError, fmt.Sprintf("ipc %s: panic: %s\n%s", which, redact.Line(fmt.Sprint(r)),
						redact.Line(string(debug.Stack()))))
				}
			}()
			hc, ok := c.(interface{ Handle() windows.Handle })
			if !ok {
				p.log.Log(engine.LevelError, fmt.Sprintf("ipc %s: connection %T has no pipe handle", which, c))
				if err := c.Close(); err != nil {
					p.log.Log(engine.LevelDebug, fmt.Sprintf("ipc %s: close: %v", which, err))
				}
				return
			}
			verify := func() (Caller, error) {
				id, err := clientIdentity(hc.Handle())
				if err != nil {
					return Caller{}, err
				}
				return p.verify(id)
			}
			err := serve(ctx, c, verify)
			var rej *RejectedError
			switch {
			case errors.As(err, &rej):
				p.log.Log(engine.LevelWarn, fmt.Sprintf("ipc %s: client rejected: %s", which, rej.Error()))
			case err != nil:
				p.log.Log(engine.LevelWarn, fmt.Sprintf("ipc %s: connection ended: %s", which, redact.Line(err.Error())))
			}
		}()
	}
}

// Close — закрыть каналы и дождаться соединений (каждое закрывается по ctx).
func (p *Pipes) Close() error {
	p.cancel()
	err := p.closeListeners()
	p.wg.Wait()
	return err
}

func (p *Pipes) closeListeners() error {
	var errs []error
	for _, l := range p.ls {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
