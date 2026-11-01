package coreerr

import (
	"errors"
	"fmt"
	"testing"
)

// TestCode — код находится и в обёрнутой ошибке; ошибка без кода — пустой код (вызывающий показывает её как
// внутреннюю и пишет целиком). Текст начинается с кода — так его разбирает служба Kotlin.
func TestCode(t *testing.T) {
	cause := errors.New("boom")
	e := Wrap(EngineNotBuilt, cause, "xray %s", "v1")
	if e.Error() != "engine_not_built: xray v1: boom" || !errors.Is(e, cause) {
		t.Errorf("error: %q", e.Error())
	}
	if Code(fmt.Errorf("start: %w", e)) != EngineNotBuilt {
		t.Error("wrapped code")
	}
	if Code(cause) != "" || Code(nil) != "" {
		t.Error("code of a plain error")
	}
	if New(FeedSchemaUnsupported, "v%d", 2).Error() != "feed_schema_unsupported: v2" {
		t.Error("new")
	}
}
