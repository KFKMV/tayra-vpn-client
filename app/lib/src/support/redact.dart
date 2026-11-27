// Очистка журнала перед выгрузкой (Ф1-12, Ф1-13; VPN-system docs/19: параметры серверов не показываются и не
// экспортируются, в том числе в диагностике). Журнал и так пишется без адресов, ключей и токенов (log.dart), а это —
// вторая линия: всё, что похоже на адрес, ключ, токен, UUID, почту, MAC, имя хоста или имя личной папки в пути,
// заменяется пометкой вида «[ipv4]». Виды — те же, что у панели (`redacted` в ответе POST /v1/devices/{id}/diagnostics): панель проверяет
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

  /// Совпадение, которое заменять не нужно (номер строки в стеке, время); [Match.input] — вся строка. У имён хостов —
  /// свой [_keepHost].
  final bool Function(Match m)? keep;
}

final _rules = <_Rule>[
  // Адрес с протоколом целиком: в нём бывают и хост, и токен ленты, и одноразовый код.
  _Rule('url', RegExp(r'\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s"<>]+')),
  // Почта — с буквенной зоной: «sing-box@v1.12.8» в пути модуля Go — не почта.
  _Rule('email', RegExp(r'[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)*\.[a-zA-Z]{2,63}\b')),
  // Имя личной папки в пути — своя замена (_redactUserDirs), здесь только место в порядке правил.
  _Rule('user', _userDir),
  _Rule('token', RegExp(r'\bBearer\s+\S+', caseSensitive: false)),
  _Rule(
    'uuid',
    RegExp(
      r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b',
    ),
  ),
  _Rule('mac', RegExp(r'\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b')),
  // IPv6: «::» или не меньше пяти двоеточий — так время (10:00:00) и номера строк (12:5) не попадают. Двоеточие перед
  // адресом допустимо («addr:2001:db8::1»), буква, цифра или точка — нет. Зона («%wlan0») — вместе с адресом, как у
  // панели.
  _Rule(
    'ipv6',
    RegExp(
      r'(?<![\w.])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[0-9A-Za-z]+)?(?![\w:])',
    ),
    _notIpv6,
  ),
  _Rule('ipv4', RegExp(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')),
  // Ключи и секреты: base64 или hex от 32 знаков (ключи Reality, WireGuard, пароли ShadowTLS, токены устройств).
  _Rule(
    'key',
    RegExp(r'(?<![\w/+\-])[A-Za-z0-9+/_\-]{32,}={0,2}(?![\w/+\-])'),
    _notKey,
  ),
  // Имя хоста: метки через точку (буквы любого алфавита, цифры, «_», дефис не по краям) и последняя метка из букв или
  // punycode (xn--…), в любом регистре; после имени — не буква, не цифра и не «_» (\b — только для латиницы).
  // Остаётся только то, что узнаётся по виду строки (_keepHost).
  _Rule(
    'host',
    RegExp(
      r'(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_\-]{0,61}[\p{L}\p{N}_])?\.)+(?:xn--[a-z0-9\-]{1,59}|\p{L}{2,63})(?![\p{L}\p{N}_])',
      caseSensitive: false,
      unicode: true,
    ),
  ),
];

// Личные папки в путях (как redactUserDirs панели, VPN-system internal/clientreports, и userDirs ядра; примеры —
// contract/redact/): имя пользователя Windows, Linux или macOS — персональные данные, а путь к файлу остаётся в
// выгрузке (_keepHost). Имя папки сразу после «Users» или «home» в корне пути заменяется на [user]:
// C:\Users\Eldar\AppData\Local\Tayra\Tayra.exe — C:\Users\[user]\AppData\Local\Tayra\Tayra.exe.
//   - Корень — «/» или «\» после начала текста, пробела, кавычки, «(», «=», «[», «,», «:» (диск C:, C:/, \\?\C:\) или
//     «$» (общий ресурс \\server\c$\Users\…); «Users» и «home» — в любом регистре, разделителей подряд — сколько угодно.
//   - Имя — знаки, кроме разделителей, пробельных, скобок и запрещённых в именах Windows (" < > | : * ? [ ] ; , = +).
//     Имя с пробелами («Eldar Ivanov») заменяется целиком, только если после него идёт разделитель пути или, у пути в
//     двойных кавычках, закрывающая кавычка; иначе — до первого пробела. [user] сам не совпадает.
//   - Остаются системные папки: Public, Default, Default User, All Users (Windows) и Shared (macOS).
//   - C:\ProgramData\…, C:\Program Files\… и /data/user/0/… — не личные папки.
final _userDir = RegExp(
  r'''(?:^|[\t\n\v\f\r "'(=\[,:$])[\\/]+(?:users|home)[\\/]+([^\\/\t\n\v\f\r "<>|:*?\[\]();,=+]+)''',
  caseSensitive: false,
);

/// Знаки, которых нет в имени личной папки (тот же набор, что в [_userDir]).
const _notUserName = '\\/\t\n\v\f\r "<>|:*?[]();,=+';

const _systemProfiles = {
  'public',
  'default',
  'default user',
  'all users',
  'shared',
};

/// Конец имени, первое слово которого кончается в [j]: следующие слова через пробел входят в имя, только если за ними
/// идёт разделитель пути или ([quoted] — путь в двойных кавычках) закрывающая кавычка.
int _userNameEnd(String s, int j, bool quoted) {
  var k = j;
  while (k < s.length && s[k] == ' ') {
    var w = k + 1;
    while (w < s.length && !_notUserName.contains(s[w])) {
      w++;
    }
    if (w == k + 1) break;
    if (w < s.length &&
        (s[w] == '\\' || s[w] == '/' || quoted && s[w] == '"')) {
      return w;
    }
    k = w;
  }
  return j;
}

/// Путь, корень которого в s[i], начат двойной кавычкой: она есть в том же слове до корня.
bool _quotedPath(String s, int i) {
  for (var k = i; k >= 0 && !' \t\n\v\f\r'.contains(s[k]); k--) {
    if (s[k] == '"') return true;
  }
  return false;
}

/// Имена личных папок пометкой [user] и сколько заменено.
(String, int) _redactUserDirs(String s) {
  final b = StringBuffer();
  var prev = 0;
  var n = 0;
  for (final m in _userDir.allMatches(s)) {
    final i = m.end - m[1]!.length;
    if (i < prev) continue;
    final j = _userNameEnd(s, m.end, _quotedPath(s, m.start));
    if (_systemProfiles.contains(s.substring(i, j).toLowerCase())) continue;
    b
      ..write(s.substring(prev, i))
      ..write('[user]');
    prev = j;
    n++;
  }
  if (n == 0) return (s, 0);
  b.write(s.substring(prev));
  return (b.toString(), n);
}

bool _notIpv6(Match match) {
  final m = match[0]!.split('%').first;
  if (m.contains('::')) return m.length < 3;
  return ':'.allMatches(m).length < 5;
}

// Пути API (/v1/auth/telegram/bot-login/start; части не длиннее 24 знаков — токен в пути остаётся ключом) и длинные
// имена в snake_case — не ключи: у ключа base64 есть заглавные
// буквы, у hex — цифры.
final _apiPath = RegExp(r'^/?[a-z0-9_\-]{1,24}(?:/[a-z0-9_\-]{1,24})+$');
final _lowerWord = RegExp(r'^[a-z_\-]+$');

bool _notKey(Match m) => _apiPath.hasMatch(m[0]!) || _lowerWord.hasMatch(m[0]!);

// Имена хостов — политика одна с панелью (VPN-system internal/clientreports, keepHost), ядром (core/redact, hosts) и
// службой Android (Redact.kt); общие примеры — contract/redact/redact_cases.json (копия примеров панели). Имя — метки
// через точку (буквы любого алфавита, цифры, «_», дефис) с последней меткой из букв или punycode, в любом регистре: DNS
// регистр не различает. Остаётся только то, что узнаётся по виду строки ([_keepHost]). Прежнее правило «последняя
// часть похожа на имя типа» оставляло в выгрузке «edge.example.CoM» и «node.example.Cloud» (аудит 03.11.2026).

/// Имя функции в трассировке Go: путь пакета, (*Тип). и метод (с замыканиями .func1 и параметрами [...]).
const _goFunc =
    r'(?:[\w.~-]+/)*[\w.~-]+?\.(?:\(\*?[\w.\[\], ]+\)\.)?[\w.\[\]{},$-]+';

/// Места текста, где имена через точку — код, а не хосты (те же выражения, что у панели и ядра): место — от начала
/// группы 1 до конца совпадения.
final _codeRefs = <RegExp>[
  // Трассировка Java/Kotlin: at <класс.метод>(<файл>:<строка>), «Unknown Source», «Native Method», «SourceFile».
  RegExp(
    r'(?:^|[ \t])at ([\w$./<>-]+\((?:[\w$.-]+\.(?:java|kt|kts|scala|groovy)(?::\d+)?|Unknown Source(?::\d+)?|Native Method|SourceFile(?::\d+)?)\))',
    multiLine: true,
  ),
  // Трассировка Go: функция с аргументами во всю строку («main.main()», «pkg.(*T).M(0x…)», «(...)»).
  RegExp(
    '^[ \\t]*($_goFunc\\((?:(?:0x|\\{|\\.\\.\\.)[^()\\n]*)?\\))[ \\t]*\$',
    multiLine: true,
  ),
  // Трассировка Go: где запущена горутина.
  RegExp(
    '^[ \\t]*created by ($_goFunc(?:[ \\t]+in goroutine [0-9]+)?)[ \\t]*\$',
    multiLine: true,
  ),
  // Путь к файлу: «/», «~/», «./», «../» или «C:\» в начале (не «//» — это адрес без схемы); пометка [user]
  // (_redactUserDirs) — часть пути.
  RegExp(
    r'''(?:^|[\s"'(=\[,])((?:~|\.{1,2})?/(?:[\w.@+~\\:-]|\[user\])(?:[\w.@+~/\\:-]|\[user\])*|[A-Za-z]:\\(?:[\w.@+~/\\:-]|\[user\])*)''',
  ),
];

/// Места кода в [s] ([_codeRefs]): начало группы 1 (у Dart нет её позиции — она в конце совпадения без своего
/// префикса: знака границы, «at », «created by » и пробелов) и конец совпадения.
List<(int, int)> _codeSpans(String s) => [
  for (final re in _codeRefs)
    for (final m in re.allMatches(s)) (m.start + m[0]!.indexOf(m[1]!), m.end),
];

/// Имя исключения или ошибки: пакет строчными, тип с окончанием Exception или Error (java.net.UnknownHostException,
/// *net.OpError) — зон DNS с такими окончаниями нет.
final _throwable = RegExp(
  r'^(?:[a-z][a-z0-9_]*\.)+(?:[A-Z][\w$]*)?(?:Exception|Error)$',
);

/// Разделяемая библиотека (libbox.so): .so — и зона Сомали, поэтому только с lib в начале.
final _sharedLib = RegExp(r'^lib[\w+-]*\.so$', caseSensitive: false);

/// Последняя часть имени, при которой «a.b» — файл, а не хост (как FileExtensions панели; без учёта регистра). Только
/// то, что не зона DNS: .so (Сомали), .zip и .app (gTLD) — настоящие зоны, их здесь нет. exe, dll и msi — файлы
/// Windows (Tayra.exe, wintun.dll; решение владельца 03.11.2026).
final _fileExtensions = 'apk conf dart dat db dll exe go gz java js json kt kts log msi toml txt xml yaml yml'
    .split(' ')
    .toSet();

final _identChar = RegExp(r'[\w$]');

/// Индекс перед именем: «[<цифры>].» — путь в настройках (outbounds[0].tls.server_name).
final _index = RegExp(r'\[\d+\]\.$');

/// Не хост: внутри места кода, поле настроек после индекса, библиотека, имя исключения или файл.
bool _keepHost(Match m, List<(int, int)> code) {
  final s = m.input;
  final name = m[0]!;
  if (code.any((sp) => sp.$1 <= m.start && m.end <= sp.$2) ||
      _index.hasMatch(s.substring(0, m.start)) ||
      _sharedLib.hasMatch(name)) {
    return true;
  }
  // Вложенный тип (Foo$BarException) — имя до конца идентификатора.
  var k = m.end;
  while (k < s.length && _identChar.hasMatch(s[k])) {
    k++;
  }
  if (_throwable.hasMatch(s.substring(m.start, k))) return true;
  final lower = name.toLowerCase();
  return _fileExtensions.contains(lower.substring(lower.lastIndexOf('.') + 1));
}

/// Заменяет в [input] адреса, ключи, токены, UUID, почту, MAC, имена хостов и личных папок пометками `[вид]`.
Redacted redactLog(String input) {
  var text = input;
  final counts = <String, int>{};
  for (final r in _rules) {
    if (r.kind == 'user') {
      final (out, n) = _redactUserDirs(text);
      text = out;
      if (n > 0) counts['user'] = (counts['user'] ?? 0) + n;
      continue;
    }
    // Записи кода и пути — по тексту перед заменой имён хостов (адреса и ключи в нём уже заменены).
    final spans = r.kind == 'host' ? _codeSpans(text) : const <(int, int)>[];
    text = text.replaceAllMapped(r.pattern, (m) {
      final s = m[0]!;
      if (r.kind == 'host' ? _keepHost(m, spans) : r.keep?.call(m) ?? false) {
        return s;
      }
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
