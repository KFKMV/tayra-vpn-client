#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include "flutter_window.h"
#include "utils.h"

namespace {

// Заголовок окна: по нему (и классу окна раннера) второй запуск находит первый.
constexpr const wchar_t kWindowTitle[] = L"Tayra VPN";

// Один интерфейс на сеанс пользователя (docs/08-windows-architecture.md, «Процессы и права»): мьютекс в пространстве
// имён сеанса (Local\). Второй запуск показывает окно первого и выходит.
constexpr const wchar_t kInstanceMutex[] =
    L"Local\\TayraVpnUi-6b1f0c1e-3f5a-4c2e-9a77-1d2b8f4e5a10";

// Окно уже запущенного интерфейса — на передний план. Окна ещё нет (первый
// экземпляр только запускается) — false: второй всё равно выходит, первый
// откроет своё окно сам.
bool ActivateRunningInstance() {
  HWND window = ::FindWindowW(L"FLUTTER_RUNNER_WIN32_WINDOW", kWindowTitle);
  if (window == nullptr) {
    return false;
  }
  if (::IsIconic(window)) {
    ::ShowWindow(window, SW_RESTORE);
  }
  ::SetForegroundWindow(window);
  return true;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  HANDLE instance_mutex = ::CreateMutexW(nullptr, FALSE, kInstanceMutex);
  if (instance_mutex == nullptr) {
    // Мьютекс не создан (нехватка ресурсов): проверить второй запуск нельзя —
    // интерфейс запускается как есть, причина — в выводе отладки.
    ::OutputDebugStringW(
        L"Tayra: single instance mutex is not created, starting anyway\n");
  } else if (::GetLastError() == ERROR_ALREADY_EXISTS) {
    if (!ActivateRunningInstance()) {
      ::OutputDebugStringW(
          L"Tayra: another instance is starting, its window is not shown yet\n");
    }
    ::CloseHandle(instance_mutex);
    return EXIT_SUCCESS;
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  // Размер как у телефона: экраны приложения общие с Android (app/lib).
  Win32Window::Size size(440, 820);
  if (!window.Create(kWindowTitle, origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  if (instance_mutex != nullptr) {
    ::CloseHandle(instance_mutex);
  }
  return EXIT_SUCCESS;
}
