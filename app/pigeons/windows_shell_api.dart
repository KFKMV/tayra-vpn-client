// Мост Pigeon «оболочка Windows» (раннер Win32 `Tayra.exe`, app/windows/runner/windows_shell.cpp; docs/08, «Трей,
// автозапуск и уведомления (W3)»): значок в области уведомлений (Shell_NotifyIcon) с состоянием VPN и меню, закрытие
// окна в трей, показ окна, уведомления Windows (всплывающее уведомление значка, NIF_INFO), запись автозапуска
// интерфейса в HKCU\…\Run. Всё — API Windows из процесса интерфейса (без reg.exe, PowerShell и других утилит). VPN-служба
// тут ни при чём: подключение и отключение из меню (и отключение перед закрытием приложения) идут через тот же мост
// службы, что у кнопки главного экрана. После правки:
//   cd app && dart run pigeon --input pigeons/windows_shell_api.dart
// CI проверяет, что сгенерированные файлы совпадают с этим описанием (docs/04-build-and-release.md).
import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/platform/windows/windows_shell_api.g.dart',
    dartPackageName: 'tayra_vpn',
    cppHeaderOut: 'windows/runner/windows_shell_api.g.h',
    cppSourceOut: 'windows/runner/windows_shell_api.g.cpp',
    cppOptions: CppOptions(namespace: 'tayra'),
    copyrightHeader: 'pigeons/copyright.txt',
  ),
)
/// Значок трея: у каждого состояния VPN свой знак на значке приложения (цвет и форма, светлая и тёмная панель задач).
enum TrayIcon {
  /// Подключено: зелёный круг.
  connected,

  /// Подключаемся, переподключаемся, отключаемся: жёлтое кольцо.
  connecting,

  /// Не подключено: серый круг.
  disconnected,

  /// Отказ подключения или служба недоступна: красный круг с полосой.
  failed,

  /// Kill switch держит без туннеля (интернет закрыт): красный квадрат.
  holding,
}

/// Что показать в трее: значок, подсказка (место, без параметров серверов) и пункты меню на языке интерфейса.
class TrayView {
  TrayView({
    required this.icon,
    required this.tooltip,
    required this.openLabel,
    required this.toggleLabel,
    required this.toggleEnabled,
    required this.quitLabel,
  });

  TrayIcon icon;

  /// Подсказка значка (Windows показывает до 127 знаков; длиннее — обрезается раннером).
  String tooltip;

  /// «Открыть Tayra».
  String openLabel;

  /// «Подключить» или «Отключить»; null — пункта нет (не выполнен вход).
  String? toggleLabel;

  /// Пункт «Подключить»/«Отключить» доступен (те же правила владельца, что у кнопки главного экрана).
  bool toggleEnabled;

  /// «Закрыть приложение»: интерфейс отключает VPN этого пользователя и закрывается ([WindowsShellHostApi.quit]).
  String quitLabel;
}

/// Как запущен интерфейс.
class ShellStart {
  ShellStart({required this.hidden, required this.executable});

  /// Запуск с `--tray` (автозапуск при входе в Windows): окно не показывается, только значок в трее.
  bool hidden;

  /// Полный путь `Tayra.exe` (GetModuleFileNameW) — для записи автозапуска.
  String executable;
}

/// Запись автозапуска интерфейса в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
class RunEntry {
  RunEntry({required this.command, required this.disabledByUser});

  /// Значение записи; null — записи нет.
  String? command;

  /// Пользователь выключил запись в «Диспетчере задач» → «Автозагрузка» (`…\Explorer\StartupApproved\Run`): Windows её
  /// не запускает, хотя запись есть.
  bool disabledByUser;
}

@HostApi()
abstract class WindowsShellHostApi {
  /// Как запущен интерфейс. Первый вызов — после него раннер шлёт события ([WindowsShellEvents]).
  ShellStart start();

  /// Значок трея: первый вызов добавляет его (NIM_ADD), следующие меняют. Отказ — `tray_unavailable`.
  void setTray(TrayView view);

  /// Закрытие окна: true — окно прячется в трей; false — закрытие окна закрывает приложение: раннер не закрывается
  /// сам, а сообщает интерфейсу ([WindowsShellEvents.onTrayCommand] `close`), интерфейс отключает VPN и вызывает [quit].
  void setCloseToTray(bool enabled);

  /// Закрыть приложение: окно закрывается, процесс интерфейса выходит. Интерфейс вызывает его после «Закрыть
  /// приложение» в трее или закрытия окна без трея, когда VPN этого пользователя отключён (или отключать нечего, или VPN
  /// настроил другой пользователь Windows). Служба TayraVpn продолжает работать: это служба Windows.
  void quit();

  /// Показать окно и вывести его вперёд.
  void showWindow();

  /// Уведомление Windows от значка трея (Windows 10 и 11 показывают его как всплывающее уведомление; учитывает «Не
  /// беспокоить»). Нажатие — [WindowsShellEvents.onNotificationClicked]. Отказ — `tray_unavailable`.
  void notify(String title, String body);

  /// Запись автозапуска [name]. Отказ чтения — `autostart_unavailable`.
  RunEntry readRunEntry(String name);

  /// Записать ([command]) или удалить (null) запись автозапуска [name]. Отказ — `autostart_unavailable`.
  void writeRunEntry(String name, String? command);
}

/// События раннера для интерфейса.
@FlutterApi()
abstract class WindowsShellEvents {
  /// Пункт меню трея или нажатие на значок: `toggle` («Подключить»/«Отключить»), `quit` («Закрыть приложение»), `close`
  /// (окно закрыто крестиком или Alt+F4, а прятать в трей нельзя: настройка выключена или значка нет). На `quit` и
  /// `close` раннер не закрывается сам: интерфейс отключает VPN и вызывает [WindowsShellHostApi.quit]. «Открыть» раннер
  /// выполняет сам и сообщает этим же событием (`open`).
  void onTrayCommand(String command);

  /// Окно спрятано в трей закрытием (крестик, Alt+F4).
  void onHiddenToTray();

  /// Пользователь нажал на уведомление: окно уже показано раннером.
  void onNotificationClicked();

  /// Сбой в раннере вне вызова интерфейса (значок не вернулся после перезапуска Проводника, значок темы не собрался):
  /// [place] — где, [message] — что (код Win32 и его текст).
  void onShellError(String place, String message);
}
