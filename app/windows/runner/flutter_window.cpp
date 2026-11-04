#include "flutter_window.h"

#include <optional>

#include "flutter/generated_plugin_registrant.h"
#include "ui_heartbeat.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project,
                             bool start_hidden)
    : project_(project), start_hidden_(start_hidden) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter::BinaryMessenger* messenger =
      flutter_controller_->engine()->messenger();
  shell_ = std::make_unique<WindowsShell>(GetHandle(), messenger, start_hidden_);
  shell_->SetOnShown([this]() {
    if (flutter_controller_) flutter_controller_->ForceRedraw();
  });
  tayra::WindowsShellHostApi::SetUp(messenger, shell_.get());

  // Пульс главного потока для слежения за зависаниями (ui_heartbeat.h). Таймер не поставлен — слежение пишет в журнал,
  // что не работает (TayraUiHeartbeat отвечает «нет пульса»), а не зависание.
  if (::SetTimer(GetHandle(), ui_heartbeat::kHeartbeatTimer,
                 ui_heartbeat::kHeartbeatMs, nullptr) != 0) {
    ui_heartbeat::Started();
  } else {
    ::OutputDebugStringW(
        L"Tayra: the heartbeat timer of the main thread is not set\n");
  }

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    // Запуск с --tray: окна нет, пока его не откроют из трея (WindowsShell::ShowAndActivate).
    if (!start_hidden_) this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  // Таймер пульса уходит вместе с окном. Мост оболочки снимается до движка: событий трея больше не будет.
  if (shell_) {
    if (flutter_controller_) {
      tayra::WindowsShellHostApi::SetUp(
          flutter_controller_->engine()->messenger(), nullptr);
    }
    shell_ = nullptr;
  }
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  if (message == WM_TIMER && wparam == ui_heartbeat::kHeartbeatTimer) {
    ui_heartbeat::Beat();
    return 0;
  }
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  if (shell_) {
    if (std::optional<LRESULT> handled =
            shell_->HandleMessage(hwnd, message, wparam, lparam)) {
      return *handled;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
