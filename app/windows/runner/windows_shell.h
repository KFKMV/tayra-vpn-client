#ifndef RUNNER_WINDOWS_SHELL_H_
#define RUNNER_WINDOWS_SHELL_H_

#include <flutter/binary_messenger.h>
#include <windows.h>

#include <array>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "windows_shell_api.g.h"

// Сообщение второго запуска Tayra.exe первому: «покажи окно» (main.cpp шлёт его окну уже запущенного интерфейса).
constexpr wchar_t kShowWindowMessageName[] =
    L"TayraVpnUi-Show-6b1f0c1e-3f5a-4c2e-9a77-1d2b8f4e5a10";

// Параметр запуска «только трей, без окна» (автозапуск при входе в Windows; autostart.dart, autostartTrayArgument).
constexpr char kTrayArgument[] = "--tray";

// Оболочка интерфейса Windows (docs/08-windows-architecture.md, «Трей, автозапуск и уведомления (W3)»): значок в
// области уведомлений (Shell_NotifyIconW) со знаком состояния VPN и меню, закрытие окна в трей, показ окна, уведомления
// значка (NIF_INFO), запись автозапуска в HKCU\…\Run. Только API Windows в процессе интерфейса: без reg.exe, PowerShell
// и других программ. Методы моста (pigeons/windows_shell_api.dart) и сообщения окна — в главном потоке.
class WindowsShell : public tayra::WindowsShellHostApi {
 public:
  WindowsShell(HWND window, flutter::BinaryMessenger* messenger,
               bool start_hidden);
  ~WindowsShell() override;

  WindowsShell(const WindowsShell&) = delete;
  WindowsShell& operator=(const WindowsShell&) = delete;

  // Окно показано из трея, уведомлением или вторым запуском: раннер перерисовывает содержимое Flutter.
  void SetOnShown(std::function<void()> on_shown);

  // Сообщения окна для оболочки: значок трея, перезапуск Проводника, смена темы панели задач, «покажи окно» второго
  // запуска, закрытие окна. nullopt — не её сообщение.
  std::optional<LRESULT> HandleMessage(HWND window, UINT message, WPARAM wparam,
                                       LPARAM lparam);

  // Показать окно и вывести вперёд; why — для отладочного вывода и журнала интерфейса.
  void ShowAndActivate(const char* why);

  // tayra::WindowsShellHostApi
  tayra::ErrorOr<tayra::ShellStart> Start() override;
  std::optional<tayra::FlutterError> SetTray(
      const tayra::TrayView& view) override;
  std::optional<tayra::FlutterError> SetCloseToTray(bool enabled) override;
  std::optional<tayra::FlutterError> ShowWindow() override;
  std::optional<tayra::FlutterError> Quit() override;
  std::optional<tayra::FlutterError> Notify(const std::string& title,
                                            const std::string& body) override;
  tayra::ErrorOr<tayra::RunEntry> ReadRunEntry(
      const std::string& name) override;
  std::optional<tayra::FlutterError> WriteRunEntry(
      const std::string& name, const std::string* command) override;

 private:
  // Значок: добавить (NIM_ADD + NOTIFYICON_VERSION_4) или обновить по view_. Ошибка — текст с кодом Win32.
  std::optional<std::string> ApplyTray();
  void RemoveTray();
  // Значки пяти состояний для текущей темы панели задач (знак поверх значка приложения, tray_icon_render.h).
  std::optional<std::string> BuildIcons();
  void DestroyIcons();
  void ShowMenu(int x, int y);
  // Событие интерфейсу (после Start); до него и при отказе — только отладочный вывод.
  void SendCommand(const std::string& command);
  // «Закрыть приложение» из трея (quit) или закрытие окна без трея (close): интерфейс отключает VPN и вызывает Quit.
  // Интерфейс не готов или команду не принял — закрытие сразу, без отключения (отладочный вывод с причиной).
  void AskAppToQuit(const std::string& command);
  // Закрыть окно и выйти (WM_CLOSE с quitting_).
  void QuitNow();
  void ReportError(const std::string& place, const std::string& message);

  HWND window_;
  bool start_hidden_;
  std::unique_ptr<tayra::WindowsShellEvents> events_;
  bool events_ready_ = false;
  std::function<void()> on_shown_;

  // Закрытие окна прячет его в трей (иначе — закрытие приложения через интерфейс, AskAppToQuit). До первой передачи
  // настройки интерфейсом — значение по умолчанию настройки windows_close_to_tray (true, local_settings.dart), строка
  // отладочного вывода при первом закрытии.
  bool close_to_tray_ = true;
  bool close_to_tray_from_app_ = false;
  bool quitting_ = false;

  std::optional<tayra::TrayView> view_;
  bool tray_added_ = false;
  bool dark_taskbar_ = true;
  std::array<HICON, 5> icons_{};
  UINT taskbar_created_message_ = 0;
  UINT show_window_message_ = 0;
};

#endif  // RUNNER_WINDOWS_SHELL_H_
