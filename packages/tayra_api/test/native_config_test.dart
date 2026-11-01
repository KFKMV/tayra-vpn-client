import 'dart:convert';
import 'dart:io';

import 'package:tayra_api/tayra_api.dart';
import 'package:test/test.dart';

/// Настоящий ответ панели из contract/native-v1 (общий источник с тестами Go).
Object? fixture(String name) =>
    jsonDecode(File('../../contract/native-v1/$name').readAsStringSync());

void main() {
  group('native-v1', () {
    for (final name in [
      'native-v1-app-trojan-pinned.json',
      'native-v1-app-awg-peer.json',
      'native-v1-app-tuic-anytls.json',
      'native-v1-inactive.json',
    ]) {
      test('$name: round trip keeps every field', () {
        final json = fixture(name);
        final c = NativeConfig.fromJson(json);
        // Тот же JSON обратно: в образце нет поля, которого не знают наши типы, и ничего не добавлено.
        expect(c.toJson(), equals(json));
      });
    }

    test('hysteria2 obfs and hop: round trip', () {
      final json = {
        'id': 'hysteria2',
        'protocol': 'hysteria2',
        'port': 25000,
        'host': '203.0.113.7',
        'network': 'udp',
        'security': 'tls',
        'server_name': 'a.b.example.com',
        'obfs': {'type': 'salamander', 'password': '0123456789abcdef'},
        'hop': {
          'from': 20000,
          'to': 32767,
          'except': [21000, 30000],
          'interval': 30,
        },
      };
      final e = ProtocolEndpoint.fromJson(JsonReader.of(json, 'endpoint'));
      expect(e.obfs?.type, 'salamander');
      expect(e.hop?.interval, 30);
      expect(e.hop?.except, [21000, 30000]);
      expect(e.toJson(), equals(json));
      expect(e.obfs.toString(), isNot(contains('0123456789abcdef')));
    });

    test('pinned feed: choice marks, places and profiles', () {
      final c = NativeConfig.fromJson(
        fixture('native-v1-app-trojan-pinned.json'),
      );
      expect(c.active, isTrue);
      expect(c.choice.protocol, 'trojan');
      expect(c.choice.place?.country, 'DE');
      expect(c.choice.place?.city, 'Nuremberg');
      expect(c.placeOrder, 'nearest');
      final de = c.nodes[0], fi = c.nodes[1];
      expect(de.choicePlace && !fi.choicePlace, isTrue);
      expect(de.exitIpv6 && !fi.exitIpv6, isTrue);
      expect(de.cityFor('ru'), 'Нюрнберг');
      expect(fi.cityFor('ru'), 'Helsinki');
      expect(
        [
          for (final e in de.endpoints)
            '${e.profile}${e.choiceProtocol ? '*' : ''}/${e.engine}',
        ],
        [
          'vless_reality/xray',
          'vless_xhttp/xray',
          'trojan*/xray',
          'hysteria2/xray',
        ],
      );
      expect(de.unavailable!.single.reason, 'device_key_required');
      expect(fi.endpoints.single.endpoint.shadowTls?.version, 3);
      // Агент ноды образца UoT не объявил (старее 24.10.2026).
      expect(fi.endpoints.single.endpoint.udpOverTcp, isNull);
      expect(c.settings!.routing.finalOutbound, 'vpn');
      expect(c.nodes.expand((n) => n.endpoints).every((e) => e.known), isTrue);
    });

    test('apps.hidden: absent on an older panel, kept in a round trip', () {
      final json = fixture('native-v1-app-trojan-pinned.json') as Map;
      // Образец — панель старше 28.10.2026: поля hidden нет, все приложения мимо VPN исключает система.
      expect(NativeConfig.fromJson(json).settings!.routing.hiddenApps, isNull);
      final apps = ((json['settings'] as Map)['routing'] as Map)['apps'] as Map;
      apps['mode'] = 'bypass';
      apps['list'] = ['com.example.bank', 'com.example.scanner'];
      apps['hidden'] = ['com.example.bank'];
      final c = NativeConfig.fromJson(json);
      expect(c.settings!.routing.hiddenApps, ['com.example.bank']);
      expect(c.toJson(), equals(json));
    });

    test('awg peer: peer instead of unavailable, no credential', () {
      final c = NativeConfig.fromJson(fixture('native-v1-app-awg-peer.json'));
      final awg = c.nodes[0].endpoints.last;
      expect(awg.engine, 'amneziawg');
      expect(awg.credential, isEmpty);
      expect(awg.peer?.mtu, 1280);
      expect(awg.endpoint.awg?.parameters['Jc'], '6');
      expect(c.nodes[0].unavailable, isNull);
      expect(c.nodes[1].endpoints.single.endpoint.udpOverTcp, 2);
    });

    test('unknown fields are skipped, unknown values kept', () {
      final json =
          fixture('native-v1-app-trojan-pinned.json') as Map<String, Object?>;
      json['future_field'] = {'x': 1};
      final node = (json['nodes'] as List<Object?>)[1] as Map<String, Object?>;
      final ep =
          (node['endpoints'] as List<Object?>)[0] as Map<String, Object?>;
      ep['engine'] = 'future-engine';
      final c = NativeConfig.fromJson(json);
      expect(c.nodes[1].endpoints.single.engine, 'future-engine');
      expect(c.nodes[1].endpoints.single.known, isFalse);
    });

    test('wrong schema version or type is an error with a path', () {
      final json = fixture('native-v1-inactive.json') as Map<String, Object?>;
      expect(
        () => NativeConfig.fromJson({...json, 'schema_version': 2}),
        throwsFormatException,
      );
      expect(
        () => NativeConfig.fromJson({...json, 'active': 'no'}),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('native-v1.active'),
          ),
        ),
      );
      final noReq = Map<String, Object?>.from(json)..remove('requirements');
      expect(() => NativeConfig.fromJson(noReq), throwsFormatException);
    });

    test('secrets are not in toString', () {
      final c = NativeConfig.fromJson(
        fixture('native-v1-app-trojan-pinned.json'),
      );
      final s = c.nodes
          .expand((n) => n.endpoints)
          .map((e) => '${e.endpoint} ${e.endpoint.shadowTls}')
          .join(' ');
      expect(s, isNot(contains('example')));
      expect(s, isNot(contains('pppp')));
    });
  });
}
