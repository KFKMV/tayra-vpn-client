package singbox

import (
	"strings"
	"testing"
)

// testRoots — корни (PEM), которые лабораторный тест добавляет к CertificateStore: донор ShadowTLS v3 в пространстве
// имён (tunnel/live_test.go) — со своим сертификатом, а не настоящий сайт. Задаёт их только TrustRootForTest, которая
// в обычной сборке паникует: в приложении список пуст и sing-box доверяет только CertificateStore.
var testRoots []string

// TrustRootForTest — доверять ещё и корню pem (только в тестовом бинарнике: testing.Testing; иначе паника — тихо
// расширить доверие в приложении нельзя). Возвращает функцию, которая убирает корень (для t.Cleanup).
func TrustRootForTest(pem string) (restore func()) {
	if !testing.Testing() {
		panic("singbox.TrustRootForTest called outside a test binary")
	}
	prev := testRoots
	testRoots = append(append([]string(nil), prev...), strings.TrimSpace(pem))
	return func() { testRoots = prev }
}

// certificateOptions — блок certificate конфига: CertificateStore и, только в тестах, корни testRoots.
func certificateOptions() map[string]any {
	c := map[string]any{"store": CertificateStore}
	if len(testRoots) > 0 {
		c["certificate"] = append([]string(nil), testRoots...)
	}
	return c
}
