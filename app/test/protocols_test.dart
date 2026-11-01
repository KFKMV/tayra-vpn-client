import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/account/protocols.dart';

void main() {
  const values = [
    'auto',
    'vless_reality',
    'vless_xhttp',
    'vless',
    'trojan',
    'hysteria2',
    'shadowsocks',
    'tuic',
    'anytls',
    'amneziawg',
  ];
  final feed = NativeConfig.fromJson(
    jsonDecode(
      File('../contract/native-v1/native-v1-app-trojan-pinned.json')
          .readAsStringSync(),
    ),
  );

  test('profiles of a place from the feed', () {
    expect(feedProfiles(feed, country: 'FI', city: 'Helsinki'), {
      'ss_shadowtls',
    });
    expect(feedProfiles(feed, country: 'DE'), {
      'vless_reality',
      'vless_xhttp',
      'trojan',
      'hysteria2',
    });
    expect(feedProfiles(feed).length, 5);
  });

  test('choices: Auto first, setting order, only values with a profile, umbrella vless only if chosen', () {
    final de = feedProfiles(feed, country: 'DE');
    expect(protocolChoices(values, de, current: 'auto'), [
      'auto',
      'vless_reality',
      'vless_xhttp',
      'trojan',
      'hysteria2',
    ]);
    expect(protocolChoices(values, de, current: 'vless'), [
      'auto',
      'vless_reality',
      'vless_xhttp',
      'vless',
      'trojan',
      'hysteria2',
    ]);
    expect(protocolChoices(values, {'ss_shadowtls'}, current: 'auto'), [
      'auto',
      'shadowsocks',
    ]);
    expect(
      protocolChoices([...values, 'future'], {'future'}, current: 'auto'),
      ['auto'],
    );
  });

  test('profile matching follows the panel', () {
    expect(profileMatches('auto', 'anything'), isTrue);
    expect(profileMatches('shadowsocks', 'ss_shadowtls'), isTrue);
    expect(profileMatches('vless', 'vless_tls'), isTrue);
    expect(profileMatches('vless_reality', 'vless_xhttp'), isFalse);
  });

  test('profiles of a place from GET /v1/servers skip unknown ones', () {
    final servers = Servers.fromJson(
      JsonReader.of(
        jsonDecode(
          File('../packages/tayra_api/test/fixtures/servers.json')
              .readAsStringSync(),
        ),
        'servers',
      ),
    );
    expect(serverProfiles(servers, country: 'DE', city: 'Nuremberg'), {
      'vless_reality',
      'vless_xhttp',
      'hysteria2',
    });
    expect(serverProfiles(servers, country: 'US'), isEmpty);
    expect(serverProfiles(servers), {
      'vless_reality',
      'vless_xhttp',
      'hysteria2',
      'trojan',
    });
  });
}
