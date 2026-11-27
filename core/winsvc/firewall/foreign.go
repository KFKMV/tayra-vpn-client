package firewall

import (
	"regexp"
	"strings"
)

// systemResource — имя provider ссылкой на строку ресурса системной библиотеки («@bfe.dll,-1217», «@%SystemRoot%\
// system32\mpssvc.dll,-1234»): так называют свои provider компоненты Windows (на чистой Windows Server 2025 в CI —
// provider BFE с двумя фильтрами блокировки на ALE connect, прогон 07.11.2026). Строку служба не разворачивает: это не
// имя программы для пользователя, а признак компонента Windows.
var systemResource = regexp.MustCompile(`(?i)^@[^,]*\.dll,\s*-?\d+$`)

// microsoftName — provider самой Windows по имени: «Microsoft …», «Windows …» или ссылка на ресурс библиотеки
// (systemResource). Такие в список чужих фильтров блокировки не идут (ForeignConnectBlocks).
func microsoftName(name string) bool {
	return strings.HasPrefix(name, "Microsoft ") || strings.HasPrefix(name, "Windows ") || systemResource.MatchString(name)
}
