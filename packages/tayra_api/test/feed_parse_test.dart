import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tayra_api/tayra_api.dart';
import 'package:test/test.dart';

/// Настоящий ответ панели (contract/native-v1), увеличенный до [nodes] нод по [endpoints] входов: входы образца
/// повторяются с новыми id, ноды — с новыми именами.
Uint8List bigFeed({int nodes = 40, int endpoints = 10}) {
  final j = jsonDecode(
    File('../../contract/native-v1/native-v1-app-awg-peer.json')
        .readAsStringSync(),
  ) as Map<String, Object?>;
  final src = (j['nodes']! as List).cast<Map<String, Object?>>();
  final eps = [for (final n in src) ...(n['endpoints']! as List)];
  Object? copy(Object? v) => jsonDecode(jsonEncode(v));
  j['nodes'] = [
    for (var i = 0; i < nodes; i++)
      {
        ...(copy(src[i % src.length])! as Map<String, Object?>),
        'name': 'node-$i',
        'endpoints': [
          for (var e = 0; e < endpoints; e++)
            {
              ...(copy(eps[e % eps.length])! as Map<String, Object?>),
              'id': 'ep-$e',
            },
        ],
      },
  ];
  return Uint8List.fromList(utf8.encode(jsonEncode(j)));
}

void main() {
  test(
    'a feed of 40 nodes × 10 entries is parsed off the calling isolate',
    () async {
      final body = bigFeed();
      expect(feedParsedInIsolate(body.length), isTrue);
      final p = await parseNativeFeed(body);
      expect(p.offMain, isTrue);
      expect(p.isolate, feedIsolateName);
      expect(p.config.nodes, hasLength(40));
      expect(p.config.nodes.first.endpoints, hasLength(10));
      // Тот же результат, что разбор на месте.
      expect(p.config.toJson(), parseNativeFeedHere(body).config.toJson());
    },
  );

  test(
    'a small feed is parsed in place: an isolate costs more than the parse',
    () async {
      final body = File(
        '../../contract/native-v1/native-v1-app-trojan-pinned.json',
      ).readAsBytesSync();
      expect(feedParsedInIsolate(body.length), isFalse);
      final p = await parseNativeFeed(body);
      expect(p.offMain, isFalse);
      expect(p.config.nodes, isNotEmpty);
    },
  );

  test(
    'a broken large feed fails with FormatException from the isolate',
    () async {
      final body = bigFeed();
      // Обрезанный JSON того же размера порядка — разбор в изоляте, ошибка доходит до вызывающего.
      final broken = Uint8List.sublistView(body, 0, body.length - 10);
      await expectLater(
        parseNativeFeed(broken),
        throwsA(isA<FormatException>()),
      );
    },
  );
}
