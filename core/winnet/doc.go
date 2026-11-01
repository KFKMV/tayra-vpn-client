// Package winnet — сеть под туннелем службы Windows (docs/08-windows-architecture.md, «Туннель»): какой интерфейс сейчас
// ведёт в интернет мимо TUN (монитор маршрутов sing-tun), аналог VpnService.protect Android (Protector: привязка сокета
// движка к этому интерфейсу IP_UNICAST_IF / IPV6_UNICAST_IF) и DNS этого интерфейса для имён нод мимо туннеля (Resolve).
//
// Реализация — только Windows (*_windows.go); на других ОС пакет пуст. Почему IP_UNICAST_IF, а не bind_interface
// sing-box: одна и та же привязка нужна всем трём движкам (sing-box, Xray-core, amneziawg-go — через engine.Protector,
// как на Android), она следует за сменой сети (интерфейс берётся при каждом сокете), а bind_interface sing-box — имя
// интерфейса в конфиге одного sing-box, неизменное до перезапуска. Тот же способ у wireguard-go на Windows
// (conn.StdNetBind, BindSocketToInterface) и у sing-box (control.BindToInterface).
package winnet
