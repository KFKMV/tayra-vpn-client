//go:build windows

// Команда tayra-service — служба Windows TayraVpn (docs/08-windows-architecture.md):
//
//	tayra-service.exe              — запуск SCM (как служба); не из SCM — ошибка с подсказкой
//	tayra-service.exe --console    — в терминале для отладки (журнал — и в stderr, Ctrl+C — остановка)
//	tayra-service.exe install      — зарегистрировать службу или обновить её настройки (установка поверх) и источник
//	                                 журнала событий «Tayra VPN»; у пользователей её вызывает установщик
//	                                 (app/windows/installer/tayra.iss), в разработке и CI — вручную
//	tayra-service.exe start        — запустить службу и дождаться запуска (установщик)
//	tayra-service.exe stop         — остановить службу и дождаться остановки (установщик перед заменой файлов; VPN не
//	                                 отключается: kill switch держит, пока службы нет)
//	tayra-service.exe uninstall    — остановить и удалить службу, снять её kill switch и источник журнала событий
//	tayra-service.exe remove-autostart — удалить «Tayra VPN» из HKCU\…\Run всех пользователей (программа удаления)
//	tayra-service.exe remove-data  — удалить C:\ProgramData\Tayra (программа удаления, по выбору пользователя)
//
// Эти команды — для установщика и администратора (терминал «от имени администратора»): SCM, реестр профилей и папку
// данных обычный пользователь менять не может.
//
// Команды администратора запущенной службе — диагностика (docs/08, «Команды администратора»): в обычной работе устройство
// службе передаёт приложение после входа (W2), а эти команды нужны поддержке и проверке на машине. Нужен терминал «от
// имени администратора»: служба принимает только свой tayra-service.exe с повышением; администратору доступно и
// устройство другого пользователя Windows (каждое такое действие — строка журнала службы).
//
//	tayra-service.exe set-device   — адрес ленты устройства из stdin (одна строка; на экран и в журнал не выводится)
//	tayra-service.exe clear-device — удалить адрес ленты, ленту и владельца устройства, отключить VPN
//	tayra-service.exe connect      — «Подключить» (место и протокол — выбор устройства в ленте)
//	tayra-service.exe disconnect   — «Отключить» (снимает kill switch)
//	tayra-service.exe status       — состояние VPN (JSON, без адресов, ключей и SID)
//	tayra-service.exe wg-key       — открытый ключ WireGuard/AmneziaWG устройства (для PUT /v1/devices/{id}/wg-key)
//	tayra-service.exe log          — журнал службы (log.read): файлы service.log* или, при «Не хранить», строки этого
//	                                 запуска из памяти
//
// Других параметров нет: незнакомый — ошибка, а не тихий запуск в режиме по умолчанию.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/svc"

	"github.com/kfkmv/android-vpn-client/core/winsvc"
)

const usage = "usage: tayra-service [--console|install|start|stop|uninstall|remove-autostart|remove-data|set-device|clear-device|" +
	"connect|disconnect|status|wg-key|log]"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tayra-service:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("one argument at most, got %q (%s)", args, usage)
	}
	cmd := ""
	if len(args) == 1 {
		cmd = args[0]
	}
	switch cmd {
	case "":
		isSvc, err := svc.IsWindowsService()
		if err != nil {
			return fmt.Errorf("detect the service manager: %w", err)
		}
		if !isSvc {
			return fmt.Errorf("not started by the service manager: run it as the %s service or with --console", winsvc.ServiceName)
		}
		return winsvc.RunService()
	case "--console":
		return winsvc.RunConsole()
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("executable: %w", err)
		}
		created, err := winsvc.Install(exe)
		if err != nil {
			return err
		}
		how := "settings updated (installed over)"
		if created {
			how = "installed"
		}
		fmt.Printf("service %s %s for %s; event log source %q registered\n", winsvc.ServiceName, how, exe, winsvc.EventSource)
		return nil
	case "start":
		if err := winsvc.Start(); err != nil {
			return err
		}
		fmt.Printf("service %s is running\n", winsvc.ServiceName)
		return nil
	case "stop":
		if err := winsvc.Stop(); err != nil {
			return err
		}
		fmt.Printf("service %s is stopped (or not installed)\n", winsvc.ServiceName)
		return nil
	case "uninstall":
		if err := winsvc.Uninstall(); err != nil {
			return err
		}
		fmt.Printf("service %s removed, its kill switch and event log source removed\n", winsvc.ServiceName)
		return nil
	case "remove-autostart":
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("executable: %w", err)
		}
		return winsvc.RemoveAutostart(filepath.Join(filepath.Dir(exe), winsvc.ClientImageName), func(s string) { fmt.Println(s) })
	case "remove-data":
		return winsvc.RemoveServiceData(func(s string) { fmt.Println(s) })
	case "set-device":
		fmt.Fprintln(os.Stderr, "paste the device feed url (https://…) and press Enter; it is not shown or logged:")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !(errors.Is(err, io.EOF) && line != "") {
			return fmt.Errorf("read the feed url from stdin: %w", err)
		}
		_, err = winsvc.ToolCall(winsvc.MethodDeviceSet, winsvc.DeviceSetParams{FeedURL: strings.TrimSpace(line)})
		if err != nil {
			return err
		}
		fmt.Println("device feed url saved by the service")
		return nil
	case "clear-device":
		return printCall(winsvc.MethodDeviceClear, nil, "device feed url cleared, vpn disconnected")
	case "connect":
		return printCall(winsvc.MethodConnect, nil, "connect requested: see `tayra-service status`")
	case "disconnect":
		return printCall(winsvc.MethodDisconnect, nil, "disconnect requested: see `tayra-service status`")
	case "status":
		r, err := winsvc.ToolCall(winsvc.MethodStatus, nil)
		if err != nil {
			return err
		}
		var v any
		if err := json.Unmarshal(r, &v); err != nil {
			return err
		}
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	case "log":
		r, err := winsvc.ToolCall(winsvc.MethodLogRead, nil)
		if err != nil {
			return err
		}
		var lr winsvc.LogResult
		if err := json.Unmarshal(r, &lr); err != nil {
			return err
		}
		for _, line := range lr.Lines {
			fmt.Println(line)
		}
		return nil
	case "wg-key":
		r, err := winsvc.ToolCall(winsvc.MethodWGKey, winsvc.WGKeyParams{})
		if err != nil {
			return err
		}
		var k winsvc.WGKeyResult
		if err := json.Unmarshal(r, &k); err != nil {
			return err
		}
		fmt.Println(k.PublicKey)
		return nil
	}
	return fmt.Errorf("unknown argument %q (%s)", cmd, usage)
}

func printCall(method string, params any, done string) error {
	if _, err := winsvc.ToolCall(method, params); err != nil {
		return err
	}
	fmt.Println(done)
	return nil
}
