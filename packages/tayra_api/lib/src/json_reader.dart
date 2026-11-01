/// Чтение JSON с проверкой типов: поле не того типа — [FormatException] с путём до поля, а не молчаливое
/// значение по умолчанию. Незнакомые поля пропускаются (контракт растёт добавлениями).
class JsonReader {
  JsonReader(this._map, this.path);

  factory JsonReader.of(Object? value, String path) {
    if (value is Map<String, Object?>) return JsonReader(value, path);
    throw FormatException('$path: expected an object, got ${_kind(value)}');
  }

  final Map<String, Object?> _map;
  final String path;

  /// Объект как есть (подстановки ошибок: строки и числа).
  Map<String, Object?> get raw => Map.unmodifiable(_map);

  bool has(String key) => _map.containsKey(key) && _map[key] != null;

  Object? _required(String key) {
    if (!_map.containsKey(key)) {
      throw FormatException('$path.$key: required field is missing');
    }
    return _map[key];
  }

  T _typed<T>(String key, Object? v) {
    if (v is T) return v;
    throw FormatException('$path.$key: expected $T, got ${_kind(v)}');
  }

  String string(String key) => _typed<String>(key, _required(key));
  bool boolean(String key) => _typed<bool>(key, _required(key));
  int integer(String key) => _typed<int>(key, _required(key));

  /// Необязательное поле: нет поля или null — null.
  String? optString(String key) =>
      has(key) ? _typed<String>(key, _map[key]) : null;
  int? optInt(String key) => has(key) ? _typed<int>(key, _map[key]) : null;
  bool? optBool(String key) => has(key) ? _typed<bool>(key, _map[key]) : null;

  /// Число JSON (целое или дробное) как double; нет поля или null — null.
  double? optNum(String key) =>
      has(key) ? _typed<num>(key, _map[key]).toDouble() : null;

  /// Значение поля как есть (настройки: строка, логическое или список строк); нет поля — null.
  Object? value(String key) => _map[key];

  /// Ключи объекта по порядку ответа.
  Iterable<String> get keys => _map.keys;

  DateTime dateTime(String key) {
    final s = string(key);
    final d = DateTime.tryParse(s);
    if (d == null) {
      throw FormatException('$path.$key: not an RFC 3339 time: "$s"');
    }
    return d;
  }

  /// Необязательное время RFC 3339: нет поля или null — null.
  DateTime? optDateTime(String key) => has(key) ? dateTime(key) : null;

  JsonReader object(String key) => JsonReader.of(_required(key), '$path.$key');
  JsonReader? optObject(String key) =>
      has(key) ? JsonReader.of(_map[key], '$path.$key') : null;

  List<T> list<T>(String key, T Function(Object? item, String path) item) =>
      _list(key, _required(key), item);

  List<T>? optList<T>(String key, T Function(Object? item, String path) item) =>
      has(key) ? _list(key, _map[key], item) : null;

  List<T> _list<T>(
    String key,
    Object? v,
    T Function(Object? item, String path) item,
  ) {
    if (v is! List<Object?>) {
      throw FormatException('$path.$key: expected an array, got ${_kind(v)}');
    }
    return [for (var i = 0; i < v.length; i++) item(v[i], '$path.$key[$i]')];
  }

  /// Массив объектов.
  List<T> objects<T>(String key, T Function(JsonReader r) item) =>
      list(key, (v, p) => item(JsonReader.of(v, p)));

  /// Объект «ключ → объект» (например `effective` настроек аккаунта).
  Map<String, T> objectMap<T>(String key, T Function(JsonReader r) item) {
    final r = object(key);
    return {for (final k in r._map.keys) k: item(r.object(k))};
  }

  List<String> strings(String key) => list(key, stringItem);
  List<String>? optStrings(String key) => optList(key, stringItem);

  Map<String, String> stringMap(String key) => _stringMap(key, _required(key));
  Map<String, String>? optStringMap(String key) =>
      has(key) ? _stringMap(key, _map[key]) : null;

  Map<String, String> _stringMap(String key, Object? v) {
    final r = JsonReader.of(v, '$path.$key');
    return {for (final k in r._map.keys) k: r.string(k)};
  }

  static String stringItem(Object? v, String path) {
    if (v is String) return v;
    throw FormatException('$path: expected String, got ${_kind(v)}');
  }

  static int intItem(Object? v, String path) {
    if (v is int) return v;
    throw FormatException('$path: expected int, got ${_kind(v)}');
  }

  static String _kind(Object? v) =>
      v == null ? 'null' : v.runtimeType.toString();
}
