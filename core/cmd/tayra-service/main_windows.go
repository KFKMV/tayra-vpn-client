//go:build windows

// Команда tayra-service — служба Windows TayraVpn (docs/08-windows-architecture.md):
//
//	tayra-service.exe              — запуск SCM (как служба); не из SCM — ошибка с подсказкой
//	tayra-service.exe --console    — в терминале для отладки (журнал — и в stderr, Ctrl+C — остановка)
//	tayra-service.exe install      — зарегистрировать службу (разработка и CI; у пользователей — установщик, W4)
//	tayra-service.exe uninstall    — остановить и удалить службу
//
// Других параметров нет: незнакомый — ошибка, а не тихий запуск в режиме по умолчанию.
package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows/svc"

	"github.com/kfkmv/android-vpn-client/core/winsvc"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tayra-service:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("one argument at most, got %q (usage: tayra-service [--console|install|uninstall])", args)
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
		if err := winsvc.Install(exe); err != nil {
			return err
		}
		fmt.Printf("service %s installed for %s\n", winsvc.ServiceName, exe)
		return nil
	case "uninstall":
		if err := winsvc.Uninstall(); err != nil {
			return err
		}
		fmt.Printf("service %s removed\n", winsvc.ServiceName)
		return nil
	}
	return fmt.Errorf("unknown argument %q (usage: tayra-service [--console|install|uninstall])", cmd)
}
