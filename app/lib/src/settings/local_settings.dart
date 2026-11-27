// Локальные настройки приложения (хранятся только на этом устройстве): та же схема, что у настроек устройства на
// панели (VPN-system docs/04; правила проекта, «Настройки»): ключ, вид, значение по умолчанию, варианты, описание и
// взаимоисключение. Значения по умолчанию записываются явно при первом запуске и попадают в журнал; при чтении ничего
// не подставляется. Описание каждой настройки — docs/07-configuration.md.
//
// Чистый Dart без Flutter: логику проверяют обычные тесты (test/local_settings_test.dart).

import 'dart:async';

import '../log.dart';

enum SettingKind {
  /// Один из вариантов [LocalSettingSpec.options].
  choice,

  /// Включено или выключено: значения "true" и "false".
  toggle,
}

class LocalSettingSpec {
  const LocalSettingSpec({
    required this.key,
    required this.kind,
    required this.defaultValue,
    this.options = const [],
    this.excludes = const [],
    this.windowsOnly = false,
  });

  final String key;
  final SettingKind kind;

  /// Значение по умолчанию: вариант из [options] или "true"/"false".
  final String defaultValue;
  final List<String> options;

  /// Только у переключателей: несовместимые переключатели. Включение этого выключает их, и ответ [LocalSettingsStore.set]
  /// это сообщает (`switchedOff`). Несовместимое сочетание сохранить нельзя.
  final List<String> excludes;

  /// Настройка только приложения Windows (трей, автозапуск интерфейса, уведомления Windows): на Android её нет в
  /// хранилище ([localSettingSpecsFor]) — значение по умолчанию там не пишется и не читается.
  final bool windowsOnly;

  bool valid(String v) => switch (kind) {
    SettingKind.choice => options.contains(v),
    SettingKind.toggle => v == 'true' || v == 'false',
  };
}

/// Настройки приложения. Новая настройка добавляется сюда, в тексты (ARB) и в docs/07-configuration.md.
const localSettingSpecs = [
  // Тема: как в системе (по умолчанию), светлая, тёмная (VPN-system docs/14, «Тема»).
  LocalSettingSpec(
    key: 'theme_mode',
    kind: SettingKind.choice,
    defaultValue: 'system',
    options: ['system', 'light', 'dark'],
  ),
  // Язык интерфейса: как в системе (по умолчанию) или выбранный. После входа главным станет язык аккаунта (Ф1-8).
  LocalSettingSpec(
    key: 'language',
    kind: SettingKind.choice,
    defaultValue: 'system',
    options: ['system', 'en', 'ru'],
  ),
  // Пояснение перед системным запросом разрешения VPN (VpnService.prepare) уже показано и принято
  // (screens/vpn_permission_intro.dart). По умолчанию — нет: пояснение показывается один раз, до первого запроса.
  // Это отметка приложения, а не выбор пользователя: на экране настроек её нет.
  LocalSettingSpec(
    key: 'vpn_permission_intro_shown',
    kind: SettingKind.toggle,
    defaultValue: 'false',
  ),
  // Канал обновлений (VPN-system docs/16, «Подписанный список версий»): stable по умолчанию; beta — выпуск с большим
  // version_code из двух каналов. На экране — только в сборке с ключами списка (RELEASE_LIST_PUBKEYS).
  LocalSettingSpec(
    key: 'update_channel',
    kind: SettingKind.choice,
    defaultValue: 'stable',
    options: ['stable', 'beta'],
  ),
  // Проверять обновления при запуске и раз в сутки. По умолчанию — да; выключено — только кнопка «Проверить
  // обновления» в настройках.
  LocalSettingSpec(
    key: 'update_auto_check',
    kind: SettingKind.toggle,
    defaultValue: 'true',
  ),
  // Подключать VPN после установки обновления, если перед установкой он был включён (BroadcastReceiver на
  // MY_PACKAGE_REPLACED, PackageReplacedReceiver.kt). По умолчанию — да; выключено — после обновления VPN выключен, пока
  // пользователь не нажмёт «Подключить». Уведомление «Tayra VPN обновлён» показывается в обоих случаях.
  LocalSettingSpec(
    key: 'update_reconnect_vpn',
    kind: SettingKind.toggle,
    defaultValue: 'true',
  ),
  // Показывать уведомление о блокировке (docs/07, «Блокировка приложений»): пока VPN не подключён, а блокирующий VPN
  // работает, Android требует уведомление службы переднего плана. По умолчанию — да (канал «Состояние VPN»); выключено —
  // то же уведомление в отдельном беззвучном канале «Блокировка приложений (тихо)», который пользователь может выключить в
  // системных настройках. Передаётся службе :vpn (VpnController.syncServiceSettings), действует сразу.
  LocalSettingSpec(
    key: 'vpn_block_notice',
    kind: SettingKind.toggle,
    defaultValue: 'true',
  ),
  // Проверять подключение, когда телефон спит (Doze, docs/07, «Doze и батарея»): будильник раз в 15 мин будит телефон,
  // служба проверяет текущий вариант и при отказе переключает. По умолчанию — нет: телефон не будим, проверка — после
  // пробуждения (экран включился). Значение передаётся службе :vpn (VpnController.syncServiceSettings), она хранит его
  // сама.
  LocalSettingSpec(
    key: 'vpn_checks_while_asleep',
    kind: SettingKind.toggle,
    defaultValue: 'false',
  ),
  // Срок хранения журналов на устройстве, дней (docs/03, «Журнал»): записи журнала интерфейса, журнала службы и ядра и
  // журнала переключений старше него удаляются, даже если предел по размеру не набран. «0» — «Не хранить» (по
  // умолчанию с 27.10.2026, решение владельца; до этого — 7 дней): журналы не пишутся на диск, в памяти — только
  // текущий запуск (журнал интерфейса — до 500 записей, службы — до 256 КБ), сохранённые файлы удаляются при выборе.
  // У существующих установок значение уже записано явно и не меняется. Значение передаётся службе :vpn
  // (VpnController.syncServiceSettings) и журналу интерфейса (main.dart); на Windows — службе TayraVpn методом
  // log.retention (те же варианты и то же значение по умолчанию у службы, core/winsvc/logretention.go; docs/07).
  LocalSettingSpec(
    key: logRetentionDaysKey,
    kind: SettingKind.choice,
    defaultValue: logRetentionOff,
    options: [logRetentionOff, '1', '3', '7', '14', '30'],
  ),
  // Проверять, что блокирует сеть, когда вариант не отвечает (план #91, Ф2-3; docs/07, «Проверки блокировок»): служба
  // мимо туннеля проверяет адрес, имена и передачу данных, «Авто» учитывает вывод, итог уходит отчётом (если включена
  // настройка устройства «Отчёты о блокировках»). По умолчанию — да. Значение передаётся службе :vpn.
  LocalSettingSpec(
    key: 'vpn_block_checks',
    kind: SettingKind.toggle,
    defaultValue: 'true',
  ),
  // Пауза вместо отключения при постоянной VPN Android (docs/07, «Постоянная VPN: пауза и предупреждение Android»):
  // «Отключить» оставляет интерфейс VPN без туннеля — трафик напрямую (с «Блокировать соединения без VPN» —
  // блокируется), и Android не показывает «Нет подключения к постоянной VPN». По умолчанию — да (решение 28.10.2026);
  // выключено — «Отключить» в приложении сначала предупреждает, затем выключает VPN полностью. Передаётся службе :vpn.
  LocalSettingSpec(
    key: 'vpn_always_on_pause',
    kind: SettingKind.toggle,
    defaultValue: 'true',
  ),
  // Подключаться при включении телефона (docs/07, «Подключение при включении телефона»; BootReceiver, AutoStart.kt):
  // после BOOT_COMPLETED служба подключает VPN, как «Подключить», по сохранённой ленте. Замена «Постоянной VPN»
  // Android, которая не мешает включать другие VPN. Нет разрешения VPN, входа или ленты, работает другой VPN — не
  // подключается: строка в журнале службы и уведомление. По умолчанию — нет (решение 29.10.2026: включает сам
  // пользователь). Совместима с паузой и блокировкой после перезагрузки (блокировка — раньше подключения). Передаётся
  // службе :vpn — приёмник загрузки читает её файл.
  // На Windows это «Подключать VPN при включении компьютера» (решение 02.11.2026; docs/07, «Подключение при включении
  // компьютера»): то же значение уходит службе TayraVpn методом boot.connect, и служба подключает VPN сама при первом
  // своём запуске после включения Windows — без интерфейса. Не зависит от [windowsAutostartKey] (одна не меняет другую).
  LocalSettingSpec(
    key: connectOnBootKey,
    kind: SettingKind.toggle,
    defaultValue: 'false',
  ),
  // Windows (W3; docs/07, «Трей, автозапуск и уведомления Windows»). Закрытие окна (крестик, Alt+F4) прячет его в трей,
  // интерфейс остаётся (значок трея — состояние VPN, меню), VPN работает дальше. По умолчанию — да; выключено —
  // закрытие окна закрывает приложение и отключает VPN этого пользователя (как «Закрыть приложение» в трее;
  // windows_shell.dart, WindowsShell.quit).
  LocalSettingSpec(
    key: windowsCloseToTrayKey,
    kind: SettingKind.toggle,
    defaultValue: 'true',
    windowsOnly: true,
  ),
  // Windows: пояснение «Tayra работает в трее…» уже показано (один раз — при первом закрытии окна в трей). Отметка
  // приложения, а не выбор пользователя: на экране настроек её нет.
  LocalSettingSpec(
    key: windowsTrayNoticeShownKey,
    kind: SettingKind.toggle,
    defaultValue: 'false',
    windowsOnly: true,
  ),
  // Windows: запускать интерфейс при входе в Windows — только значок в трее, без окна (запись HKCU\…\Run с
  // `"<путь Tayra.exe>" --tray`, platform/windows/autostart.dart). По умолчанию — нет: включает пользователь. Это только
  // интерфейс: VPN-служба и так работает как служба Windows; подключение VPN при включении компьютера — отдельная
  // настройка [connectOnBootKey]. Выход из приложения («Выйти», конец сессии) настройку выключает и запись удаляет.
  LocalSettingSpec(
    key: windowsAutostartKey,
    kind: SettingKind.toggle,
    defaultValue: 'false',
    windowsOnly: true,
  ),
  // Windows: уведомления (platform/windows/notifications.dart) — каждое отдельно. Текст — без параметров серверов (место
  // — страна и город). Нажатие открывает окно.
  // «VPN подключён» — подключение, начатое кнопкой, из трея или службой при включении компьютера. По умолчанию — да.
  LocalSettingSpec(
    key: notifyConnectedKey,
    kind: SettingKind.toggle,
    defaultValue: 'true',
    windowsOnly: true,
  ),
  // «VPN отключился» — подключённый VPN перестал работать без «Отключить» (отказ с кодом). По умолчанию — да.
  LocalSettingSpec(
    key: notifyLostKey,
    kind: SettingKind.toggle,
    defaultValue: 'true',
    windowsOnly: true,
  ),
  // «Интернет закрыт» — kill switch держит без туннеля, пока VPN не подключится снова или не нажать «Отключить». По
  // умолчанию — да.
  LocalSettingSpec(
    key: notifyKillSwitchKey,
    kind: SettingKind.toggle,
    defaultValue: 'true',
    windowsOnly: true,
  ),
  // «Переподключение» — после сна или смены сети служба переподключилась сама. По умолчанию — да (решение владельца
  // 03.11.2026): это часть восстановления VPN, о нём пользователь узнаёт сразу.
  LocalSettingSpec(
    key: notifyReconnectedKey,
    kind: SettingKind.toggle,
    defaultValue: 'true',
    windowsOnly: true,
  ),
  // Уведомления о новой версии своей настройки нет (решение владельца 03.11.2026): его показывают, когда новую версию
  // нашла автопроверка обновлений, то есть по настройке update_auto_check. Ключ notify_update прежних сборок больше не
  // читается (retiredLocalSettingKeys).
];

/// Ключи настроек прежних версий: при открытии хранилища их записи удаляются со строкой в журнале, а не лежат молча.
const retiredLocalSettingKeys = ['notify_update'];

/// Настройки этой платформы: на Android — без [LocalSettingSpec.windowsOnly] (их там нет ни в хранилище, ни на экране).
List<LocalSettingSpec> localSettingSpecsFor({required bool windows}) => [
  for (final s in localSettingSpecs)
    if (windows || !s.windowsOnly) s,
];

/// Ключ настройки «Сворачивать в трей при закрытии» (Windows).
const windowsCloseToTrayKey = 'windows_close_to_tray';

/// Ключ отметки «пояснение о трее показано» (Windows).
const windowsTrayNoticeShownKey = 'windows_tray_notice_shown';

/// Ключ настройки «Запускать Tayra при входе в Windows».
const windowsAutostartKey = 'windows_autostart';

/// Ключи уведомлений Windows.
const notifyConnectedKey = 'notify_vpn_connected';
const notifyLostKey = 'notify_vpn_lost';
const notifyKillSwitchKey = 'notify_kill_switch';
const notifyReconnectedKey = 'notify_vpn_reconnected';

/// Ключ настройки «Проверять обновления автоматически»: она же включает уведомление Windows о новой версии.
const updateAutoCheckKey = 'update_auto_check';

/// Ключ настройки «Подключаться при включении телефона».
const connectOnBootKey = 'vpn_connect_on_boot';

/// Ключ настройки срока хранения журналов.
const logRetentionDaysKey = 'log_retention_days';

/// Значение «Не хранить» настройки `log_retention_days`.
const logRetentionOff = '0';

/// Срок хранения журнала интерфейса ([AppLog.setRetention]) из настройки `log_retention_days` — сразу и при каждом
/// изменении, со строкой в журнале. «Не хранить» — без срока: журнал интерфейса и так только в памяти, в нём остаётся
/// текущий запуск (до [AppLog.capacity] записей). Подписка живёт, пока живёт приложение.
StreamSubscription<SettingsChange> syncLogRetention(
  AppLog log,
  LocalSettingsStore settings,
) {
  void apply() {
    final days = int.parse(settings.value(logRetentionDaysKey));
    if (days == 0) {
      log.setRetention(null);
      log.info(
        'app log keeps only this run in memory, nothing on disk (log_retention_days=0)',
      );
      return;
    }
    log.setRetention(Duration(days: days));
    log.info('app log keeps entries for $days day(s) (log_retention_days)');
  }

  apply();
  return settings.changes
      .where((c) => c.key == logRetentionDaysKey)
      .listen((_) => apply());
}

/// Хранилище строк ключ → значение (SharedPreferences в приложении, память в тестах).
abstract interface class SettingsBackend {
  Future<Map<String, String>> readAll(Set<String> keys);
  Future<void> write(String key, String value);

  /// Удаляет запись (ключ настройки прежней версии, [retiredLocalSettingKeys]).
  Future<void> remove(String key);
}

/// Итог изменения: что изменено и что выключено из-за взаимоисключения.
class SettingsChange {
  SettingsChange(this.key, this.value, this.switchedOff);

  final String key;
  final String value;
  final List<String> switchedOff;
}

/// Настройку нельзя сохранить: незнакомый ключ или значение. Код — для текста ошибки (docs/05-errors.md).
class SettingsError implements Exception {
  SettingsError(this.code, this.message);

  /// local_setting_unknown или local_setting_value_invalid.
  final String code;
  final String message;

  @override
  String toString() => 'SettingsError($code): $message';
}

class LocalSettingsStore {
  LocalSettingsStore._(this._backend, this._specs, this._values, this._log);

  final SettingsBackend _backend;
  final Map<String, LocalSettingSpec> _specs;
  final Map<String, String> _values;
  final AppLog _log;
  final _changes = StreamController<SettingsChange>.broadcast();

  /// Изменения настроек — для перерисовки интерфейса.
  Stream<SettingsChange> get changes => _changes.stream;

  /// Открывает хранилище: недостающие значения записывает по умолчанию, неверные (например, от старой версии)
  /// перезаписывает значением по умолчанию — и то и другое строкой в журнале.
  static Future<LocalSettingsStore> open(
    SettingsBackend backend,
    List<LocalSettingSpec> specs,
    AppLog log,
  ) async {
    final byKey = <String, LocalSettingSpec>{};
    for (final s in specs) {
      if (byKey.containsKey(s.key)) {
        throw ArgumentError('duplicate local setting ${s.key}');
      }
      if (!s.valid(s.defaultValue)) {
        throw ArgumentError(
          'local setting ${s.key}: default "${s.defaultValue}" is not valid',
        );
      }
      for (final x in s.excludes) {
        if (s.kind != SettingKind.toggle) {
          throw ArgumentError(
            'local setting ${s.key}: only toggles can exclude',
          );
        }
        if (!specs.any((o) => o.key == x && o.kind == SettingKind.toggle)) {
          throw ArgumentError(
            'local setting ${s.key} excludes unknown toggle $x',
          );
        }
      }
      byKey[s.key] = s;
    }
    // Записи настроек прежних версий удаляются — каждая строкой в журнале (настройку убрали, её запись не лежит молча).
    final retired = await backend.readAll(retiredLocalSettingKeys.toSet());
    for (final e in retired.entries) {
      await backend.remove(e.key);
      log.info(
        'local setting ${e.key}=${e.value} of an older version removed: the setting no longer exists',
      );
    }
    final stored = await backend.readAll(byKey.keys.toSet());
    final values = <String, String>{};
    for (final s in specs) {
      final v = stored[s.key];
      if (v == null) {
        await backend.write(s.key, s.defaultValue);
        log.info('local setting default written: ${s.key}=${s.defaultValue}');
        values[s.key] = s.defaultValue;
      } else if (!s.valid(v)) {
        await backend.write(s.key, s.defaultValue);
        log.warn(
          'local setting ${s.key} had an invalid stored value "$v": rewritten to the default ${s.defaultValue}',
        );
        values[s.key] = s.defaultValue;
      } else {
        values[s.key] = v;
      }
    }
    // Включённые несовместимые переключатели (могли остаться от старой версии) — сразу видно в журнале.
    for (final s in specs) {
      for (final x in s.excludes) {
        if (values[s.key] == 'true' && values[x] == 'true') {
          log.warn(
            'local settings ${s.key} and $x are both on although they exclude each other',
          );
        }
      }
    }
    return LocalSettingsStore._(backend, byKey, values, log);
  }

  String value(String key) {
    final v = _values[key];
    if (v == null) throw StateError('local setting $key is not defined');
    return v;
  }

  bool toggle(String key) => value(key) == 'true';

  /// Сохраняет значение. Включение переключателя выключает несовместимые с ним — их ключи в `switchedOff`.
  Future<SettingsChange> set(String key, String v) async {
    final spec = _specs[key];
    if (spec == null) {
      throw SettingsError(
        'local_setting_unknown',
        'local setting $key does not exist',
      );
    }
    if (!spec.valid(v)) {
      throw SettingsError(
        'local_setting_value_invalid',
        'local setting $key: "$v" is not a valid value',
      );
    }
    final off = <String>[];
    if (spec.kind == SettingKind.toggle && v == 'true') {
      for (final x in spec.excludes) {
        if (_values[x] == 'true') off.add(x);
      }
    }
    for (final x in off) {
      await _backend.write(x, 'false');
      _values[x] = 'false';
    }
    await _backend.write(key, v);
    _values[key] = v;
    _log.info(
      'local setting changed: $key=$v${off.isEmpty ? '' : ' (switched off: ${off.join(', ')})'}',
    );
    final change = SettingsChange(key, v, off);
    _changes.add(change);
    return change;
  }

  Future<void> close() => _changes.close();
}

/// Хранилище в памяти — для тестов.
class MemorySettingsBackend implements SettingsBackend {
  MemorySettingsBackend([Map<String, String>? initial]) : data = {...?initial};

  final Map<String, String> data;

  @override
  Future<Map<String, String>> readAll(Set<String> keys) async => {
    for (final k in keys)
      if (data.containsKey(k)) k: data[k]!,
  };

  @override
  Future<void> write(String key, String value) async => data[key] = value;

  @override
  Future<void> remove(String key) async => data.remove(key);
}
