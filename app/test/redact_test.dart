import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/support/redact.dart';

void main() {
  test('addresses, keys, tokens, UUID, email, MAC and hosts are replaced', () {
    const line =
        'connect https://sub.example.net/sub/tok?format=native-v1 via 203.0.113.7:443 '
        'and [2001:db8::1]:8443, fe80:0:0:0:200:f8ff:fe21:67cf; uuid 8d0f4b8e-6c1e-4d55-9c55-1a2b3c4d5e6f; '
        'user a@example.org; Authorization: Bearer abc.def; mac 00:1A:2B:3C:4D:5E; '
        'reality key 9H3kq0aQ9xvT1VbZp2Lm8RfXc4Yt6Ws0Jd5Ne7Ug1Ko; sni node1.example.com';
    final r = redactLog(line);
    for (final secret in [
      'sub.example.net',
      '203.0.113.7',
      '2001:db8::1',
      'fe80:0:0:0:200:f8ff:fe21:67cf',
      '8d0f4b8e',
      'a@example.org',
      'abc.def',
      '00:1A:2B',
      '9H3kq0aQ9xvT1VbZp2Lm8RfXc4Yt6Ws0Jd5Ne7Ug1Ko',
      'node1.example.com',
    ]) {
      expect(r.text, isNot(contains(secret)), reason: secret);
    }
    expect(r.counts, {
      'url': 1,
      'email': 1,
      'token': 1,
      'uuid': 1,
      'mac': 1,
      'ipv6': 2,
      'ipv4': 1,
      'key': 1,
      'host': 1,
    });
  });

  // Строки журнала sing-box 0.1.4 (core/redact TestLineIPv6): адрес IPv6 не оставляет в выгрузке ни одной группы.
  test('IPv6 in the core log is replaced whole, in every short form', () {
    const line =
        'dial tcp [2a00:1450:4010:c0e::64]:443: connect: network is unreachable; '
        'open connection to [2a02:6b8::2:242]:443; dns [::1]:53 and [fe80::1%wlan0]:853; '
        'to [2606:4700::6815:314d]:443 and [2a02:6b8:c02:900:0:f001:ac43:a0aa]:80; '
        'bare 2001:db8::1d0 and ::1 and 2001:db8:: end; addr:2001:db8::1 and 2001:db8::2: refused';
    final r = redactLog(line);
    for (final part in [
      '2a00',
      '1450',
      'c0e',
      '::64',
      '2a02',
      '242',
      '::1',
      'fe80',
      '2606',
      '314d',
      'a0aa',
      '1d0',
      'db8',
    ]) {
      expect(r.text, isNot(contains(part)), reason: '$part in ${r.text}');
    }
    expect(r.text, contains('connect: network is unreachable'));
  });

  test('times, stack frames, API paths and codes stay readable', () {
    const line =
        '2026-10-24T10:00:00.000Z WARN POST /v1/auth/telegram/bot-login/start failed: rate_limited '
        '#3 package:tayra_api/src/json_reader.dart 63:50 local_setting_value_invalid version 1.4.0 (140)';
    final r = redactLog(line);
    expect(r.text, line);
    expect(r.counts, isEmpty);
  });

  // Общие примеры (contract/redact/): redact_cases.json — копия примеров панели (VPN-system
  // internal/clientreports/testdata/redact_cases.json, источник — панель; counts — замены по видам, как в ответе
  // панели), redact_cases_client.json — примеры клиента. Имя хоста — меткой в любом регистре и алфавите («edge.example.CoM»
  // — аудит 03.11.2026), остаются только места кода и пути по виду строки.
  for (final name in ['redact_cases.json', 'redact_cases_client.json']) {
    group('contract/redact/$name', () {
      final file = jsonDecode(
        File('../contract/redact/$name').readAsStringSync(),
      ) as Map<String, dynamic>;
      final cases = (file['cases'] as List).cast<Map<String, dynamic>>();
      test('has cases', () => expect(cases, isNotEmpty));
      for (final c in cases) {
        test(c['name'] as String, () {
          final r = redactLog(c['input'] as String);
          expect(r.text, c['expected']);
          final counts = c['counts'] as Map<String, dynamic>?;
          if (counts != null) expect(r.counts, counts);
        });
      }
    });
  }

  test('tail keeps whole recent lines within the byte limit', () {
    final text = List.generate(10, (i) => 'строка $i').join('\n');
    final tail = tailBytes(text, 40);
    expect(tail.split('\n').last, 'строка 9');
    expect(tail.length, lessThan(text.length));
    expect(tail.split('\n').every((l) => l.startsWith('строка ')), isTrue);
  });
}
