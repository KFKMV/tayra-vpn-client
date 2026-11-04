// «Запускать Tayra при входе в Windows» (W3; docs/08, «Трей, автозапуск и уведомления (W3)»; docs/07): запись
// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` пользователя — без прав администратора, API Windows из раннера
// (RegSetKeyValueW, app/windows/runner/windows_shell.cpp; не reg.exe и не PowerShell). Значение — путь Tayra.exe в
// кавычках и `--tray`: Windows запускает интерфейс при входе пользователя, раннер не показывает окно, только значок в
// трее. Это только интерфейс: VPN-служба работает как служба Windows и без него; подключение VPN при включении
// компьютера — отдельная настройка `vpn_connect_on_boot` (служба). Запись удаляется, когда настройку выключили или
// пользователь вышел из Tayra; удаление программы (установщик) — W4.

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../log.dart';
import '../../settings/local_settings.dart';
import 'windows_shell_api.g.dart';

/// Имя записи в `…\CurrentVersion\Run` (его же видно в «Диспетчере задач» → «Автозагрузка»).
const autostartEntryName = 'Tayra VPN';

/// Параметр запуска «только трей» (его разбирает раннер, app/windows/runner/main.cpp, kTrayArgument).
const autostartTrayArgument = '--tray';

/// Отказ автозапуска с постоянным кодом (docs/05-errors.md, «Windows: трей, автозапуск, уведомления»).
class AutostartError implements Exception {
  AutostartError(this.code, this.message);

  /// `autostart_unavailable` — запись не записалась или не удалилась; `autostart_path_invalid` — путь Tayra.exe не
  /// годится для записи (не полный путь или с кавычкой).
  final String code;
  final String message;

  static const unavailable = 'autostart_unavailable';
  static const pathInvalid = 'autostart_path_invalid';

  @override
  String toString() => 'AutostartError($code: $message)';
}

/// Значение записи для [exe] (чистая функция; test/windows_autostart_test.dart): путь в кавычках (в `Program Files`
/// есть пробел, без кавычек Windows искала бы `C:\Program.exe`) и [autostartTrayArgument]. Путь — полный путь Windows
/// (`C:\…\Tayra.exe` или `\\сервер\…`), без кавычек и переводов строк; иначе — [AutostartError.pathInvalid].
String autostartCommand(String exe) {
  final full = RegExp(r'^[A-Za-z]:\\').hasMatch(exe) || exe.startsWith(r'\\');
  if (!full ||
      exe.contains('"') ||
      exe.contains('\n') ||
      exe.contains('\r') ||
      !exe.toLowerCase().endsWith('.exe')) {
    throw AutostartError(
      AutostartError.pathInvalid,
      'the path of the app is not a full windows path to an .exe without quotes',
    );
  }
  return '"$exe" $autostartTrayArgument';
}

/// Автозапуск интерфейса: настройка [windowsAutostartKey] ↔ запись `Run`.
class WindowsAutostart {
  WindowsAutostart({
    required this.host,
    required this.settings,
    required this.log,
    required this.executable,
  });

  final WindowsShellHostApi host;
  final LocalSettingsStore settings;
  final AppLog log;

  /// Полный путь Tayra.exe (от раннера, GetModuleFileNameW).
  final String executable;

  /// Запись сейчас (для экрана настроек: «выключено в Диспетчере задач»); null — ещё не читалась или не прочиталась.
  final entry = ValueNotifier<RunEntry?>(null);

  /// Сверка при запуске: настройка включена — запись есть и с этим путём (путь сменился — запись переписывается,
  /// строкой журнала); выключена — записи нет (осталась от прежней установки — удаляется со строкой журнала). Отказ —
  /// строка `error`: экран настроек показывает настройку как есть, при её смене отказ будет виден пользователю.
  Future<void> reconcile() async {
    final on = settings.toggle(windowsAutostartKey);
    try {
      await _apply(on, why: 'start');
    } on AutostartError catch (e) {
      log.error(
        'windows autostart: not reconciled at start (${e.code}): ${e.message}',
      );
    }
  }

  /// Пользователь переключил настройку: сначала запись, затем настройка — запись не удалась, настройка не меняется
  /// ([AutostartError] вызывающему, текст с кодом на экране).
  Future<void> setEnabled(bool on) async {
    await _apply(on, why: 'the setting');
    await settings.set(windowsAutostartKey, '$on');
  }

  /// Выход из Tayra («Выйти», конец сессии): автозапуск выключается вместе с записью — без входа интерфейс при входе в
  /// Windows не нужен. Отказ — строка `error` (выход всё равно идёт).
  Future<void> signedOut() async {
    if (!settings.toggle(windowsAutostartKey) && entry.value?.command == null) {
      return;
    }
    try {
      await setEnabled(false);
      log.info('windows autostart: off because the user signed out of tayra');
    } on AutostartError catch (e) {
      log.error(
        'windows autostart: not turned off at sign-out (${e.code}): ${e.message}',
      );
    }
  }

  Future<void> _apply(bool on, {required String why}) async {
    final want = on ? autostartCommand(executable) : null;
    final RunEntry now;
    try {
      now = await host.readRunEntry(autostartEntryName);
    } on PlatformException catch (e) {
      throw AutostartError(
        AutostartError.unavailable,
        'read the run entry: ${e.code}: ${e.message}',
      );
    }
    entry.value = now;
    if (now.command == want) {
      log.info(
        'windows autostart ($why): ${on ? 'on, the run entry is in place' : 'off, no run entry'}'
        '${on && now.disabledByUser ? '; turned off by the user in task manager (startup apps): windows does not start it' : ''}',
      );
      return;
    }
    try {
      await host.writeRunEntry(autostartEntryName, want);
    } on PlatformException catch (e) {
      throw AutostartError(
        AutostartError.unavailable,
        '${on ? 'write' : 'remove'} the run entry: ${e.code}: ${e.message}',
      );
    }
    entry.value = RunEntry(command: want, disabledByUser: now.disabledByUser);
    log.info(
      'windows autostart ($why): ${switch ((on, now.command)) {
        (true, null) => 'run entry written',
        (true, _) => 'run entry rewritten (it pointed to another path or had other arguments)',
        (false, _) => 'run entry removed',
      }}',
    );
  }
}
