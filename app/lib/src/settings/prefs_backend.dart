import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';
import 'package:tayra_api/tayra_api.dart';

import '../reports/block_report_queue.dart';
import '../update/update_controller.dart';
import 'local_settings.dart';

/// Локальные настройки в SharedPreferences (процесс интерфейса). Ключи — с префиксом `setting.`, чтобы не
/// пересекаться с другими данными. Это не секреты: токены — в flutter_secure_storage (docs/03-storage-and-secrets.md).
class PrefsSettingsBackend implements SettingsBackend {
  PrefsSettingsBackend(this._prefs);

  final SharedPreferencesAsync _prefs;
  static const _prefix = 'setting.';

  @override
  Future<Map<String, String>> readAll(Set<String> keys) async {
    final all = await _prefs.getAll(
      allowList: {for (final k in keys) '$_prefix$k'},
    );
    final out = <String, String>{};
    for (final e in all.entries) {
      final v = e.value;
      // Значение не строкой (запись чужим кодом) — как «неверное»: хранилище перезапишет его значением по умолчанию
      // со строкой в журнале (LocalSettingsStore.open).
      out[e.key.substring(_prefix.length)] = v is String
          ? v
          : '<${v.runtimeType}>';
    }
    return out;
  }

  @override
  Future<void> write(String key, String value) =>
      _prefs.setString('$_prefix$key', value);

  @override
  Future<void> remove(String key) => _prefs.remove('$_prefix$key');
}

/// Очередь отчётов о блокировках в SharedPreferences (ключ `queue.block_reports`), пока она не переехала в `:vpn`
/// (reports/block_report_queue.dart).
class PrefsQueueStore implements QueueStore {
  PrefsQueueStore(this._prefs);

  final SharedPreferencesAsync _prefs;
  static const _key = 'queue.block_reports';

  @override
  Future<String?> read() => _prefs.getString(_key);

  @override
  Future<void> write(String value) => _prefs.setString(_key, value);
}

/// Адреса API или подписок в SharedPreferences (ключи `endpoints.api`, `endpoints.sub`): полученные из `/v1/config` и
/// последний ответивший. Это не секрет (адреса получает каждый клиент), но в журнал адреса не пишутся
/// (docs/03-storage-and-secrets.md, docs/07, «Резервные адреса»).
class PrefsEndpointStore implements EndpointStore {
  PrefsEndpointStore(this._prefs, EndpointKind kind)
    : _key = 'endpoints.${kind.name}';

  final SharedPreferencesAsync _prefs;
  final String _key;

  /// Запись испорчена — [FormatException]: EndpointPool.load пишет её в журнал и начинает с зашитого списка.
  @override
  Future<EndpointState?> read() async {
    final raw = await _prefs.getString(_key);
    return raw == null ? null : EndpointState.fromJson(jsonDecode(raw));
  }

  @override
  Future<void> write(EndpointState state) =>
      _prefs.setString(_key, jsonEncode(state.toJson()));
}

/// Обновления в SharedPreferences: номер последнего принятого списка версий (`update.sequence`, откат) и время
/// последней проверки (`update.checked_at`). Не секрет. Записи нет — номер 0 (список ещё не принимался) и время null
/// (проверить сейчас): так задумано для первого запуска (docs/07, «Обновления»). Время не разбирается — то же, со
/// строкой в журнале.
class PrefsUpdateStore implements UpdateStore {
  PrefsUpdateStore(this._prefs, this._warn);

  final SharedPreferencesAsync _prefs;
  final void Function(String) _warn;
  static const _seq = 'update.sequence';
  static const _checked = 'update.checked_at';

  @override
  Future<int> sequence() async => await _prefs.getInt(_seq) ?? 0;

  @override
  Future<void> setSequence(int v) => _prefs.setInt(_seq, v);

  @override
  Future<DateTime?> checkedAt() async {
    final raw = await _prefs.getString(_checked);
    if (raw == null) return null;
    final t = DateTime.tryParse(raw);
    if (t == null) {
      _warn('update: saved check time "$raw" is not a time: checking now');
    }
    return t;
  }

  @override
  Future<void> setCheckedAt(DateTime t) =>
      _prefs.setString(_checked, t.toUtc().toIso8601String());
}
