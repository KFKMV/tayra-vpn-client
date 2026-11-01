import 'dart:developer' as developer;

/// Уровень записи журнала.
enum LogLevel { debug, info, warn, error }

/// Свёртка подряд идущих одинаковых записей (docs/03-storage-and-secrets.md, «Журнал»; та же схема — у журнала службы,
/// LogFold в ServiceLog.kt): записи одинаковы, если совпадают уровень и шаблон текста — числа (в том числе время,
/// версии, номера) заменены на `#`, ключи входов вида `узел/вход` — на `<key>`.
abstract final class LogFold {
  static final _key = RegExp(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+');
  static final _number = RegExp(r'\d+');

  /// Ключей в списке свёрнутой записи не больше: дальше — числом.
  static const maxKeys = 10;

  static String template(LogLevel level, String message) =>
      '${level.name} ${message.replaceAll(_key, '<key>').replaceAll(_number, '#')}';

  static List<String> keys(String message) => [
    for (final m in _key.allMatches(message)) m.group(0)!,
  ];
}

/// Запись журнала. Адресов нод, ключей, токенов и адресов сайтов здесь быть не должно (docs/03-storage-and-secrets.md):
/// вызывающий пишет только коды, имена настроек и состояния. Очистка по шаблонам перед выгрузкой — Ф1-12.
///
/// Свёрнутая запись ([count] > 1): текст и время первой, [lastTime] — последнего повтора, ключи входов — если менялись.
class LogEntry {
  LogEntry(this.time, this.level, this.message)
    : lastTime = time,
      _firstKeys = LogFold.keys(message).toSet() {
    _addKeys(_firstKeys);
  }

  final DateTime time;
  final LogLevel level;
  final String message;

  /// Сколько подряд одинаковых записей в этой.
  int count = 1;
  DateTime lastTime;
  final Set<String> _firstKeys;
  final Set<String> _keys = {};
  int _moreKeys = 0;

  void _repeat(DateTime at, String message) {
    count++;
    lastTime = at;
    _addKeys(LogFold.keys(message));
  }

  void _addKeys(Iterable<String> keys) {
    for (final k in keys) {
      if (_keys.contains(k)) continue;
      if (_keys.length < LogFold.maxKeys) {
        _keys.add(k);
      } else {
        _moreKeys++;
      }
    }
  }

  bool get _keysVaried =>
      _keys.length != _firstKeys.length || !_keys.containsAll(_firstKeys);

  @override
  String toString() {
    final head =
        '${time.toUtc().toIso8601String()} ${level.name.toUpperCase()} $message';
    if (count == 1) return head;
    final keys = !_keysVaried
        ? ''
        : ' keys: ${_keys.join(', ')}${_moreKeys > 0 ? ' +$_moreKeys more' : ''}';
    return '$head ×$count (first ${time.toUtc().toIso8601String()}, '
        'last ${lastTime.toUtc().toIso8601String()})$keys';
  }
}

/// Журнал приложения: последние [capacity] записей в памяти (подряд одинаковые — одной записью с `×N`, [LogFold]) и
/// системный журнал (`dart:developer`, каждая запись отдельно).
///
/// Журнал на диск не пишется никогда: он живёт, пока живёт процесс интерфейса, и уходит в выгрузку для поддержки.
///
/// Срок хранения ([retention], локальная настройка `log_retention_days`, docs/07): записи старше него удаляются при
/// каждой новой записи, даже если [capacity] не набран. «Не хранить» (по умолчанию) — срока нет ([setRetention] с
/// null): только текущий запуск, до [capacity] записей. Журнал создаётся раньше настроек (их открытие пишет в него),
/// поэтому до [setRetention] действует только [capacity] — это доли секунды запуска.
class AppLog {
  AppLog({this.capacity = 500, DateTime Function()? now})
    : _now = now ?? DateTime.now;

  final int capacity;
  final DateTime Function() _now;
  final List<LogEntry> _entries = [];
  Duration? _retention;

  List<LogEntry> get entries => List.unmodifiable(_entries);

  /// Срок хранения, null — ещё не задан.
  Duration? get retention => _retention;

  /// Срок хранения из настройки `log_retention_days`: записи старше него удаляются сразу (числом — строкой `info`);
  /// null — «Не хранить»: срока нет, в памяти — текущий запуск до [capacity] записей.
  void setRetention(Duration? retention) {
    if (retention != null && retention <= Duration.zero) {
      throw ArgumentError.value(retention, 'retention', 'must be positive');
    }
    _retention = retention;
    _prune(_now());
  }

  void debug(String m) => _add(LogLevel.debug, m);
  void info(String m) => _add(LogLevel.info, m);

  /// [fold] = false — запись не сворачивается с предыдущей ([LogFold]): её числа важны каждое (длительность зависания,
  /// diag/jank_watch.dart), а свёрнутая запись хранит только текст первой.
  void warn(String m, {bool fold = true}) => _add(LogLevel.warn, m, null, fold);
  void error(String m, [Object? error, StackTrace? stack]) =>
      _add(LogLevel.error, error == null ? m : '$m: $error', stack);

  void _add(
    LogLevel level,
    String message, [
    StackTrace? stack,
    bool fold = true,
  ]) {
    final now = _now();
    _prune(now);
    final last = _entries.isEmpty ? null : _entries.last;
    if (fold &&
        last != null &&
        LogFold.template(last.level, last.message) ==
            LogFold.template(level, message)) {
      last._repeat(now, message);
    } else {
      _entries.add(LogEntry(now, level, message));
      if (_entries.length > capacity) _entries.removeAt(0);
    }
    developer.log(
      message,
      name: 'tayra',
      level: _levels[level]!,
      stackTrace: stack,
    );
  }

  void _prune(DateTime now) {
    final r = _retention;
    if (r == null) return;
    final cutoff = now.subtract(r);
    final before = _entries.length;
    _entries.removeWhere((e) => e.lastTime.isBefore(cutoff));
    final removed = before - _entries.length;
    if (removed > 0) {
      _add(
        LogLevel.info,
        'app log: $removed entr${removed == 1 ? 'y' : 'ies'} older than ${r.inDays} day(s) removed (log_retention_days)',
      );
    }
  }

  static const _levels = {
    LogLevel.debug: 500,
    LogLevel.info: 800,
    LogLevel.warn: 900,
    LogLevel.error: 1000,
  };
}
