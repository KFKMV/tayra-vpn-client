// Что интерфейс берёт из ленты native-v1: протокол пира WireGuard/AmneziaWG для `PUT /v1/devices/{id}/wg-key`
// (VPN-system docs/04, «Ключ WireGuard приложения»). Вход для подключения выбирает служба :vpn (подбор «Авто»,
// docs/07-configuration.md). Правила — docs/07-configuration.md.
//
// Чистый Dart: проверяет test/feed_choice_test.dart.

import 'package:tayra_api/tayra_api.dart';

/// Значения `wg_protocol` панели.
const wgProtocolAmneziaWg = 'amneziawg';
const wgProtocolWireGuard = 'wireguard';

/// Протокол пира для `PUT /v1/devices/{id}/wg-key` по ленте; null — отправлять ключ не нужно.
///
/// - Вход пира не работает (`peer_gateway_unavailable`) — ключ отправляется снова с тем же протоколом: панель выберет
///   другой вход.
/// - Пира ещё нет, а в ленте есть входы, ждущие ключа (`device_key_required`), — AmneziaWG, если он среди них
///   (обфускация против DPI, решение 21.10.2026), иначе WireGuard.
/// - Пир WireGuard уже есть, а пользователь выбрал протокол `amneziawg` и вход AmneziaWG ждёт ключа — AmneziaWG
///   (у устройства один ключ и один протокол пира).
String? wgProtocolFor(NativeConfig feed, {required String protocol}) {
  final waiting = <String>{};
  final gatewayDown = <String>{};
  final peers = <String>{};
  for (final n in feed.nodes) {
    for (final e in n.endpoints) {
      final p = e.peer;
      if (p != null) peers.add(p.protocol);
    }
    for (final u in n.unavailable ?? const <NativeUnavailable>[]) {
      if (u.profile != wgProtocolAmneziaWg &&
          u.profile != wgProtocolWireGuard) {
        continue;
      }
      if (u.reason == 'device_key_required') waiting.add(u.profile);
      if (u.reason == 'peer_gateway_unavailable') gatewayDown.add(u.profile);
    }
  }
  if (gatewayDown.isNotEmpty) {
    return gatewayDown.contains(wgProtocolAmneziaWg)
        ? wgProtocolAmneziaWg
        : wgProtocolWireGuard;
  }
  if (peers.isEmpty) {
    if (waiting.contains(wgProtocolAmneziaWg)) return wgProtocolAmneziaWg;
    if (waiting.contains(wgProtocolWireGuard)) return wgProtocolWireGuard;
    return null;
  }
  if (protocol == wgProtocolAmneziaWg &&
      !peers.contains(wgProtocolAmneziaWg) &&
      waiting.contains(wgProtocolAmneziaWg)) {
    return wgProtocolAmneziaWg;
  }
  return null;
}
