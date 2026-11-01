// Очистка журнала перед выгрузкой (Ф1-12, Ф1-13; VPN-system docs/19: параметры серверов не показываются и не
// экспортируются, в том числе в диагностике). Журнал и так пишется без адресов, ключей и токенов (log.dart), а это —
// вторая линия: всё, что похоже на адрес, ключ, токен, UUID, почту, MAC или имя хоста, заменяется пометкой вида
// «[ipv4]». Виды — те же, что у панели (`redacted` в ответе POST /v1/devices/{id}/diagnostics): панель проверяет
// журнал ещё раз, и если она что-то нашла, приложение пишет это в журнал — значит, здесь шаблон что-то пропустил.
//
// Чистый Dart: шаблоны проверяет test/redact_test.dart.

/// Итог очистки: текст и сколько замен каждого вида.
class Redacted {
  Redacted(this.text, this.counts);

  final String text;

  /// Вид → сколько заменено; пусто — ничего.
  final Map<String, int> counts;
}

class _Rule {
  const _Rule(this.kind, this.pattern, [this.keep]);

  final String kind;
  final RegExp pattern;

  /// Совпадение, которое заменять не нужно (номер строки в стеке, время, имя типа); [Match.input] — вся строка.
  final bool Function(Match m)? keep;
}

final _rules = <_Rule>[
  // Адрес с протоколом целиком: в нём бывают и хост, и токен ленты, и одноразовый код.
  _Rule('url', RegExp(r'\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s"<>]+')),
  _Rule('email', RegExp(r'[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+')),
  _Rule('token', RegExp(r'\bBearer\s+\S+', caseSensitive: false)),
  _Rule(
    'uuid',
    RegExp(
      r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b',
    ),
  ),
  _Rule('mac', RegExp(r'\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b')),
  // IPv6: «::» или не меньше пяти двоеточий — так время (10:00:00) и номера строк (12:5) не попадают. Двоеточие перед
  // адресом допустимо («addr:2001:db8::1»), буква, цифра или точка — нет.
  _Rule(
    'ipv6',
    RegExp(r'(?<![\w.])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])'),
    _notIpv6,
  ),
  _Rule('ipv4', RegExp(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')),
  // Ключи и секреты: base64 или hex от 32 знаков (ключи Reality, WireGuard, пароли ShadowTLS, токены устройств).
  _Rule(
    'key',
    RegExp(r'(?<![\w/+\-])[A-Za-z0-9+/_\-]{32,}={0,2}(?![\w/+\-])'),
    _notKey,
  ),
  // Имя хоста: метки через точку и буквенная зона. Файлы кода в стеке (json_reader.dart) и имена типов Go, Kotlin и
  // protobuf (*proxyman.InboundConfig, conf.Build(, java.io.IOException — журнал службы и ядра) — не хосты.
  _Rule(
    'host',
    RegExp(
      r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b',
    ),
    _notHost,
  ),
];

bool _notIpv6(Match match) {
  final m = match[0]!;
  if (m.contains('::')) return m.length < 3;
  return ':'.allMatches(m).length < 5;
}

// Пути API (/v1/auth/telegram/bot-login/start; части не длиннее 24 знаков — токен в пути остаётся ключом) и длинные
// имена в snake_case — не ключи: у ключа base64 есть заглавные
// буквы, у hex — цифры.
final _apiPath = RegExp(r'^/?[a-z0-9_\-]{1,24}(?:/[a-z0-9_\-]{1,24})+$');
final _lowerWord = RegExp(r'^[a-z_\-]+$');

bool _notKey(Match m) => _apiPath.hasMatch(m[0]!) || _lowerWord.hasMatch(m[0]!);

final _codeExt = RegExp(r'\.(dart|kt|java|go|g|so|aar|apk)$');

/// Не хост: файл кода, указатель на тип («*», перед ним), вызов («(» после) или имя типа в последней части — с
/// заглавной, со строчными и ещё одной заглавной или не короче 5 знаков (как redact.Line ядра). Зоны в журналах —
/// строчными или ЗАГЛАВНЫМИ: «Example.Com» остаётся хостом.
bool _notHost(Match m) {
  final s = m[0]!;
  if (_codeExt.hasMatch(s)) return true;
  if (m.start > 0 && m.input[m.start - 1] == '*') return true;
  if (m.end < m.input.length && m.input[m.end] == '(') return true;
  return _typeName(s.substring(s.lastIndexOf('.') + 1));
}

final _upper = RegExp('[A-Z]');
final _lower = RegExp('[a-z]');

bool _typeName(String tld) {
  if (tld.length < 2 || !_upper.hasMatch(tld[0])) return false;
  final rest = tld.substring(1);
  return _lower.hasMatch(rest) && (_upper.hasMatch(rest) || tld.length >= 5);
}

/// Заменяет в [input] адреса, ключи, токены, UUID, почту, MAC и имена хостов пометками `[вид]`.
Redacted redactLog(String input) {
  var text = input;
  final counts = <String, int>{};
  for (final r in _rules) {
    text = text.replaceAllMapped(r.pattern, (m) {
      final s = m[0]!;
      if (r.keep?.call(m) ?? false) return s;
      counts[r.kind] = (counts[r.kind] ?? 0) + 1;
      return r.kind == 'token' ? 'Bearer [token]' : '[${r.kind}]';
    });
  }
  return Redacted(text, counts);
}

/// Последние [maxBytes] байт UTF-8 текста по целым строкам (панель отказала `diagnostics_too_large`).
String tailBytes(String text, int maxBytes) {
  final lines = text.split('\n');
  final out = <String>[];
  var size = 0;
  for (var i = lines.length - 1; i >= 0; i--) {
    final n = _utf8Length(lines[i]) + 1;
    if (size + n > maxBytes) break;
    out.add(lines[i]);
    size += n;
  }
  return out.reversed.join('\n');
}

int _utf8Length(String s) {
  var n = 0;
  for (final r in s.runes) {
    n += r < 0x80
        ? 1
        : r < 0x800
        ? 2
        : r < 0x10000
        ? 3
        : 4;
  }
  return n;
}
