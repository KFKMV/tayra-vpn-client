// Package firewall — kill switch службы Windows: своя прослойка WFP (Windows Filtering Platform; docs/08-windows-
// architecture.md, «Kill switch»). Основа — wireguard-windows tunnel/firewall (MIT, WireGuard LLC; COPYING в этой
// папке): файлы types_windows*.go и types_windows_test.go скопированы из golang.zx2c4.com/wireguard/windows v1.1.1 без
// изменений (у types_windows_32.go и types_windows_64.go в строку //go:build добавлено windows: здесь модуль не только
// для Windows), вызовы fwpuclnt.dll (syscall_windows.go, zsyscall_windows.go) — те же, дополнены удалением и перечислением
// объектов; правила (firewall_windows.go) — по образцу rules.go, собраны заново под правила Tayra.
//
// Отличия от wireguard-windows:
//   - сессия нединамическая: фильтры живут после конца процесса службы (сбой, снятие задачи) — kill switch держит, пока
//     его не снимут явно (Remove: «Отключить», удаление службы) или пока Windows не перезагрузится (объекты без флага
//     PERSISTENT BFE после перезагрузки не восстанавливает — решение docs/08);
//   - provider и sublayer — с постоянными GUID (ProviderKey, SublayerKey): служба после перезапуска находит свои объекты,
//     сверяет их и снимает или заменяет одной транзакцией;
//   - сокетам службы разрешены только адреса входов нод и DNS (порт 53) для имён нод, а не весь трафик; всему остальному
//     — TUN, loopback, DHCP, NDP, локальная сеть (только при lan_bypass) и сети tun_exclude ленты; DNS (53, 853) мимо
//     TUN закрыт и для локальной сети.
package firewall
