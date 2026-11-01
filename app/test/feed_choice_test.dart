import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/account/feed_choice.dart';

NativeConfig _feed(String name, [String Function(String)? edit]) {
  var s = File('../contract/native-v1/$name.json').readAsStringSync();
  if (edit != null) s = edit(s);
  return NativeConfig.fromJson(jsonDecode(s));
}

void main() {
  test('wg protocol: waiting AmneziaWG without a peer — amneziawg; a peer — nothing to send', () {
    expect(
      wgProtocolFor(_feed('native-v1-app-trojan-pinned'), protocol: 'auto'),
      wgProtocolAmneziaWg,
    );
    expect(
      wgProtocolFor(_feed('native-v1-app-awg-peer'), protocol: 'auto'),
      isNull,
    );
    expect(
      wgProtocolFor(_feed('native-v1-app-awg-peer'), protocol: 'amneziawg'),
      isNull,
    );
  });

  test('wg protocol: only WireGuard waits — wireguard; the peer gateway is down — the same protocol again', () {
    final wgOnly = _feed(
      'native-v1-app-trojan-pinned',
      (s) => s
          .replaceAll('"profile": "amneziawg"', '"profile": "wireguard"')
          .replaceAll(
            '"profile_label": "AmneziaWG"',
            '"profile_label": "WireGuard"',
          ),
    );
    expect(wgProtocolFor(wgOnly, protocol: 'auto'), wgProtocolWireGuard);
    final down = _feed(
      'native-v1-app-trojan-pinned',
      (s) =>
          s.replaceAll('"device_key_required"', '"peer_gateway_unavailable"'),
    );
    expect(wgProtocolFor(down, protocol: 'auto'), wgProtocolAmneziaWg);
    final other = _feed(
      'native-v1-app-trojan-pinned',
      (s) => s.replaceAll('"device_key_required"', '"peer_on_other_node"'),
    );
    expect(wgProtocolFor(other, protocol: 'auto'), isNull);
  });
}
