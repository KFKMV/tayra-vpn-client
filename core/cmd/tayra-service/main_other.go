//go:build !windows

// Команда tayra-service — служба Windows (main_windows.go). На других системах её нет: сборка даёт программу, которая
// сразу отказывает с понятной ошибкой, чтобы go build ./... и go vet ./... на Linux проходили, а запуск не был тихим.
package main

import (
	"fmt"
	"os"
	"runtime"
)

func main() {
	fmt.Fprintf(os.Stderr, "tayra-service: Windows only (this build is %s/%s)\n", runtime.GOOS, runtime.GOARCH)
	os.Exit(1)
}
