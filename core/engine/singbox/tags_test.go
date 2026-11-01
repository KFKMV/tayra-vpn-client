package singbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBuildScriptTags — AAR собирается с теми же тегами, что тесты и CI (BuildTags): иначе в приложении не было бы
// протоколов, которые тесты проверили.
func TestBuildScriptTags(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "build-aar.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `TAGS="`+BuildTags+`"`) {
		t.Errorf("build-aar.sh does not build with tags %s", BuildTags)
	}
	if !tagsBuilt {
		t.Errorf("tests run without tags %s", BuildTags)
	}
}
