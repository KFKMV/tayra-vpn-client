//go:build tools

// Инструменты сборки AAR (docs/04-build-and-release.md): gomobile и gobind закреплены этой записью в go.mod — CI ставит
// их командой go install без версии из папки core, то есть ровно той версии golang.org/x/mobile, что здесь.
package tools

import (
	_ "golang.org/x/mobile/bind"
	_ "golang.org/x/mobile/cmd/gobind"
	_ "golang.org/x/mobile/cmd/gomobile"
)
