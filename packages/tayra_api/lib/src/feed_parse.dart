// Разбор тела ленты native-v1 (UTF-8 JSON → NativeConfig) в вызывающем изоляте или в отдельном.
//
// Зачем отдельный изолят: в приложении разбор идёт в UI-изоляте Flutter, и пока он идёт, кадры не строятся. Замер
// 29.10.2026 (образец contract/native-v1, увеличенный до 40 нод × 10 входов, 182 КБ): 4–7 мс в AOT и 15–36 мс в JIT на
// Xeon 2.1 ГГц; на телефоне среднего класса — в несколько раз дольше, то есть несколько пропущенных кадров. Маленькая
// лента (2–5 нод, 4–25 КБ) разбирается меньше чем за миллисекунду: запуск изолята стоит дороже самого разбора, поэтому
// она разбирается на месте. Порог — [feedIsolateMinBytes] (docs/07-configuration.md, «Зависания интерфейса»).

import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'native_config.dart';

/// Лента не меньше этого размера (байт тела) разбирается в отдельном изоляте ([parseNativeFeedInIsolate]); меньше —
/// на месте ([parseNativeFeedHere]). 32 КБ — примерно 7 нод по 10 входов.
const feedIsolateMinBytes = 32 * 1024;

/// Имя изолята разбора ленты (видно в [ParsedFeed.isolate] и в отладчике).
const feedIsolateName = 'native-v1 feed parse';

/// Разобранная лента: где и сколько шёл разбор (для журнала и тестов; параметров серверов здесь нет).
class ParsedFeed {
  ParsedFeed(this.config, {required this.isolate, required this.elapsed});

  final NativeConfig config;

  /// Имя изолята, в котором шёл разбор: [feedIsolateName] — отдельный, иначе — изолят вызывающего.
  final String isolate;

  /// Время разбора (UTF-8, JSON и типы), без запуска изолята.
  final Duration elapsed;

  /// Разбор шёл в отдельном изоляте.
  bool get offMain => isolate == feedIsolateName;
}

/// Выносится ли лента размером [bytes] в отдельный изолят.
bool feedParsedInIsolate(int bytes) => bytes >= feedIsolateMinBytes;

/// Разбор в изоляте вызывающего. Тело не JSON или не native-v1 — [FormatException].
ParsedFeed parseNativeFeedHere(Uint8List body) {
  final sw = Stopwatch()..start();
  final config = NativeConfig.fromJson(jsonDecode(utf8.decode(body)));
  return ParsedFeed(
    config,
    isolate: Isolate.current.debugName ?? '',
    elapsed: sw.elapsed,
  );
}

/// Разбор в отдельном изоляте ([Isolate.run]: тело копируется туда, результат возвращается без копирования). Ошибка
/// разбора — та же [FormatException], что у [parseNativeFeedHere].
Future<ParsedFeed> parseNativeFeedInIsolate(Uint8List body) =>
    Isolate.run(() => parseNativeFeedHere(body), debugName: feedIsolateName);

/// Разбор по размеру: от [feedIsolateMinBytes] — в отдельном изоляте, меньше — на месте.
Future<ParsedFeed> parseNativeFeed(Uint8List body) async =>
    feedParsedInIsolate(body.length)
    ? await parseNativeFeedInIsolate(body)
    : parseNativeFeedHere(body);
