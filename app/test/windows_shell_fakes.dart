// Раннер Windows-заглушка для тестов оболочки (трей, уведомления, автозапуск): что интерфейс передал раннеру. Настоящие
// Shell_NotifyIcon, уведомления и реестр — CI на Windows и машина владельца (docs/08, «Проверка W3 на машине»).
import 'package:flutter/services.dart';
import 'package:tayra_vpn/src/platform/windows/windows_shell_api.g.dart';

class FakeShellHost extends WindowsShellHostApi {
  FakeShellHost({this.hidden = false});

  bool hidden;
  String executable = r'C:\Program Files\Tayra\Tayra.exe';
  final trays = <TrayView>[];
  final notices = <(String, String)>[];
  final closeToTray = <bool>[];

  /// Сколько раз интерфейс попросил закрыть приложение (quit) и показать окно (showWindow).
  var quits = 0;
  var shown = 0;

  /// Запись HKCU\…\Run «Tayra VPN» (null — нет) и отметка «выключено в Диспетчере задач».
  final run = <String, String>{};
  bool disabledByUser = false;

  /// Отказ записи в реестр — код (как у раннера: autostart_unavailable).
  String? writeFails;
  String? trayFails;

  @override
  Future<ShellStart> start() async =>
      ShellStart(hidden: hidden, executable: executable);

  @override
  Future<void> setTray(TrayView view) async {
    if (trayFails case final code?) {
      throw PlatformException(code: code, message: 'Shell_NotifyIconW: 1460');
    }
    trays.add(view);
  }

  @override
  Future<void> setCloseToTray(bool enabled) async => closeToTray.add(enabled);

  @override
  Future<void> showWindow() async => shown++;

  @override
  Future<void> quit() async => quits++;

  @override
  Future<void> notify(String title, String body) async =>
      notices.add((title, body));

  @override
  Future<RunEntry> readRunEntry(String name) async =>
      RunEntry(command: run[name], disabledByUser: disabledByUser);

  @override
  Future<void> writeRunEntry(String name, String? command) async {
    if (writeFails case final code?) {
      throw PlatformException(code: code, message: 'RegSetKeyValueW: 5');
    }
    if (command == null) {
      run.remove(name);
    } else {
      run[name] = command;
    }
  }
}
