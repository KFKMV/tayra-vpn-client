#include "windows_shell.h"

#include <shellapi.h>
#include <windowsx.h>

#include <cstring>
#include <utility>
#include <vector>

#include "resource.h"
#include "tray_icon_render.h"
#include "utils.h"

namespace {

// Номер значка у окна и сообщение его событий (NOTIFYICON_VERSION_4: событие — в LOWORD(lParam)).
constexpr UINT kTrayIconId = 1;
constexpr UINT kTrayCallbackMessage = WM_APP + 0x54;

// Пункты меню трея.
enum MenuCommand : UINT { kMenuOpen = 1, kMenuToggle = 2, kMenuQuit = 3 };

// Автозапуск интерфейса пользователя (без прав администратора) и отметка «выключено в Диспетчере задач».
constexpr wchar_t kRunKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kStartupApprovedKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

// Тема панели задач: SystemUsesLightTheme (0 — тёмная). Нет значения (Windows 10 до 1903: панель всегда тёмная) —
// тёмная, это запасной путь с отладочным выводом.
constexpr wchar_t kPersonalizeKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
constexpr wchar_t kSystemLightValue[] = L"SystemUsesLightTheme";

std::wstring Utf16FromUtf8(const std::string& utf8) {
  if (utf8.empty()) return std::wstring();
  const int length = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
      static_cast<int>(utf8.size()), nullptr, 0);
  if (length <= 0) return std::wstring();
  std::wstring out(static_cast<size_t>(length), L'\0');
  ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                        static_cast<int>(utf8.size()), out.data(), length);
  return out;
}

// «error 5: Access is denied.» — код Win32 и его текст (язык системы), для журнала интерфейса.
std::string Win32Text(DWORD code) {
  wchar_t* text = nullptr;
  const DWORD n = ::FormatMessageW(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
          FORMAT_MESSAGE_IGNORE_INSERTS,
      nullptr, code, 0, reinterpret_cast<wchar_t*>(&text), 0, nullptr);
  std::string out = "error " + std::to_string(code);
  if (n > 0 && text != nullptr) {
    std::wstring w(text, n);
    while (!w.empty() && (w.back() == L'\r' || w.back() == L'\n' ||
                          w.back() == L' ')) {
      w.pop_back();
    }
    out += ": " + Utf8FromUtf16(w.c_str());
  }
  if (text != nullptr) ::LocalFree(text);
  return out;
}

void Debug(const std::string& text) {
  ::OutputDebugStringW(Utf16FromUtf8("Tayra: " + text + "\n").c_str());
}

// Строка в поле NOTIFYICONDATAW фиксированной длины: длиннее — обрезается (с нулём в конце).
template <size_t N>
void CopyField(wchar_t (&field)[N], const std::string& utf8) {
  const std::wstring text = Utf16FromUtf8(utf8);
  const size_t n = text.size() < N - 1 ? text.size() : N - 1;
  std::memcpy(field, text.data(), n * sizeof(wchar_t));
  field[n] = L'\0';
}

bool TaskbarIsDark(bool* from_default) {
  DWORD light = 0;
  DWORD size = sizeof(light);
  const LSTATUS status =
      ::RegGetValueW(HKEY_CURRENT_USER, kPersonalizeKey, kSystemLightValue,
                     RRF_RT_REG_DWORD, nullptr, &light, &size);
  *from_default = status != ERROR_SUCCESS;
  return *from_default || light == 0;
}

// Значок приложения размером size×size: пиксели BGRA (альфа не умножена). Значок без альфы — альфа из маски.
std::optional<std::string> AppIconPixels(int size,
                                          std::vector<uint32_t>* pixels) {
  HICON base = static_cast<HICON>(::LoadImageW(
      ::GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
      size, size, LR_DEFAULTCOLOR));
  if (base == nullptr) return "LoadImageW: " + Win32Text(::GetLastError());
  ICONINFO info{};
  if (!::GetIconInfo(base, &info)) {
    const DWORD error = ::GetLastError();
    ::DestroyIcon(base);
    return "GetIconInfo: " + Win32Text(error);
  }
  BITMAPINFO bi{};
  bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  bi.bmiHeader.biWidth = size;
  bi.bmiHeader.biHeight = -size;  // сверху вниз
  bi.bmiHeader.biPlanes = 1;
  bi.bmiHeader.biBitCount = 32;
  bi.bmiHeader.biCompression = BI_RGB;
  pixels->assign(static_cast<size_t>(size) * size, 0);
  HDC dc = ::GetDC(nullptr);
  std::optional<std::string> error;
  if (info.hbmColor == nullptr ||
      ::GetDIBits(dc, info.hbmColor, 0, static_cast<UINT>(size),
                  pixels->data(), &bi, DIB_RGB_COLORS) == 0) {
    error = "GetDIBits (icon colors) failed";
  } else {
    bool has_alpha = false;
    for (const uint32_t p : *pixels) {
      if ((p >> 24) != 0) {
        has_alpha = true;
        break;
      }
    }
    if (!has_alpha && info.hbmMask != nullptr) {
      std::vector<uint32_t> mask(pixels->size(), 0);
      if (::GetDIBits(dc, info.hbmMask, 0, static_cast<UINT>(size),
                      mask.data(), &bi, DIB_RGB_COLORS) == 0) {
        error = "GetDIBits (icon mask) failed";
      } else {
        for (size_t i = 0; i < pixels->size(); ++i) {
          const uint32_t alpha = (mask[i] & 0x00FFFFFF) != 0 ? 0 : 0xFF;
          (*pixels)[i] = ((*pixels)[i] & 0x00FFFFFF) | (alpha << 24);
        }
      }
    }
  }
  ::ReleaseDC(nullptr, dc);
  if (info.hbmColor != nullptr) ::DeleteObject(info.hbmColor);
  if (info.hbmMask != nullptr) ::DeleteObject(info.hbmMask);
  ::DestroyIcon(base);
  return error;
}

// Значок из пикселей BGRA (32 бита с альфой, маска пустая: Windows берёт прозрачность из альфы).
HICON IconFromPixels(const std::vector<uint32_t>& pixels, int size) {
  BITMAPV5HEADER bi{};
  bi.bV5Size = sizeof(bi);
  bi.bV5Width = size;
  bi.bV5Height = -size;
  bi.bV5Planes = 1;
  bi.bV5BitCount = 32;
  bi.bV5Compression = BI_BITFIELDS;
  bi.bV5RedMask = 0x00FF0000;
  bi.bV5GreenMask = 0x0000FF00;
  bi.bV5BlueMask = 0x000000FF;
  bi.bV5AlphaMask = 0xFF000000;
  void* bits = nullptr;
  HDC dc = ::GetDC(nullptr);
  HBITMAP color =
      ::CreateDIBSection(dc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS,
                         &bits, nullptr, 0);
  ::ReleaseDC(nullptr, dc);
  if (color == nullptr || bits == nullptr) return nullptr;
  std::memcpy(bits, pixels.data(), pixels.size() * sizeof(uint32_t));
  std::vector<uint8_t> mask_bits(
      static_cast<size_t>((size + 15) / 16) * 2 * static_cast<size_t>(size), 0);
  HBITMAP mask = ::CreateBitmap(size, size, 1, 1, mask_bits.data());
  HICON icon = nullptr;
  if (mask != nullptr) {
    ICONINFO info{};
    info.fIcon = TRUE;
    info.hbmMask = mask;
    info.hbmColor = color;
    icon = ::CreateIconIndirect(&info);
    ::DeleteObject(mask);
  }
  ::DeleteObject(color);
  return icon;
}

}  // namespace

WindowsShell::WindowsShell(HWND window, flutter::BinaryMessenger* messenger,
                           bool start_hidden)
    : window_(window),
      start_hidden_(start_hidden),
      events_(std::make_unique<tayra::WindowsShellEvents>(messenger)) {
  taskbar_created_message_ = ::RegisterWindowMessageW(L"TaskbarCreated");
  show_window_message_ = ::RegisterWindowMessageW(kShowWindowMessageName);
  if (taskbar_created_message_ == 0 || show_window_message_ == 0) {
    Debug("RegisterWindowMessageW: " + Win32Text(::GetLastError()) +
          " (the tray icon does not come back after an Explorer restart, or a "
          "second start does not show this window)");
  }
}

WindowsShell::~WindowsShell() {
  RemoveTray();
  DestroyIcons();
}

void WindowsShell::SetOnShown(std::function<void()> on_shown) {
  on_shown_ = std::move(on_shown);
}

void WindowsShell::SendCommand(const std::string& command) {
  if (!events_ready_) {
    Debug("tray command " + command + " before the app is ready");
    return;
  }
  events_->OnTrayCommand(
      command, [] {},
      [command](const tayra::FlutterError& e) {
        Debug("tray command " + command + " not delivered: " + e.code() +
              " " + e.message());
      });
}

void WindowsShell::AskAppToQuit(const std::string& command) {
  if (!events_ready_) {
    // Интерфейс ещё не готов (до Start) или его оболочка не запустилась: отключить VPN некому — окно закрывается сразу,
    // VPN остаётся как есть (его держит служба). Явный путь со строкой отладочного вывода.
    Debug(command + " before the app is ready: quitting without disconnecting the vpn");
    QuitNow();
    return;
  }
  events_->OnTrayCommand(
      command, [] {},
      [this, command](const tayra::FlutterError& e) {
        // Интерфейс команду не принял: закрыть его иначе нельзя — закрывается без отключения VPN (строка отладочного
        // вывода с причиной).
        Debug("tray command " + command + " not delivered: " + e.code() + " " +
              e.message() + "; quitting without disconnecting the vpn");
        QuitNow();
      });
}

void WindowsShell::QuitNow() {
  quitting_ = true;
  ::PostMessageW(window_, WM_CLOSE, 0, 0);
}

void WindowsShell::ReportError(const std::string& place,
                               const std::string& message) {
  Debug(place + ": " + message);
  if (!events_ready_) return;
  events_->OnShellError(
      place, message, [] {},
      [place](const tayra::FlutterError& e) {
        Debug("shell error of " + place + " not delivered: " + e.code());
      });
}

void WindowsShell::ShowAndActivate(const char* why) {
  ::ShowWindow(window_, ::IsIconic(window_) ? SW_RESTORE : SW_SHOW);
  ::SetForegroundWindow(window_);
  if (on_shown_) on_shown_();
  Debug(std::string("window shown: ") + why);
  SendCommand("open");
}

std::optional<LRESULT> WindowsShell::HandleMessage(HWND window, UINT message,
                                                   WPARAM wparam,
                                                   LPARAM lparam) {
  if (message == kTrayCallbackMessage) {
    switch (LOWORD(lparam)) {
      case NIN_SELECT:
      case NIN_KEYSELECT:
        ShowAndActivate("tray icon");
        return 0;
      case WM_CONTEXTMENU:
        ShowMenu(GET_X_LPARAM(wparam), GET_Y_LPARAM(wparam));
        return 0;
      case NIN_BALLOONUSERCLICK:
        ShowAndActivate("notification");
        if (events_ready_) {
          events_->OnNotificationClicked([] {}, [](const tayra::FlutterError& e) {
            Debug("notification click not delivered: " + e.code());
          });
        }
        return 0;
      default:
        return 0;
    }
  }
  if (taskbar_created_message_ != 0 && message == taskbar_created_message_) {
    // Проводник перезапустился: значков трея больше нет — значок добавляется заново.
    tray_added_ = false;
    if (view_.has_value()) {
      if (auto error = ApplyTray()) ReportError("tray after an explorer restart", *error);
    }
    return 0;
  }
  if (show_window_message_ != 0 && message == show_window_message_) {
    ShowAndActivate("a second start of Tayra.exe");
    return 0;
  }
  switch (message) {
    case WM_CLOSE:
      if (quitting_) return std::nullopt;
      if (!close_to_tray_) {
        // «Сворачивать в трей при закрытии окна» выключена: закрытие окна закрывает приложение — сначала интерфейс
        // отключает VPN этого пользователя, затем вызывает Quit.
        AskAppToQuit("close");
        return 0;
      }
      if (!tray_added_) {
        // Значка нет (панели задач нет, интерфейс его ещё не передал или раннер не ответил): спрятанное окно было бы
        // не открыть — закрытие закрывает приложение (с отключением VPN, как выше).
        Debug("closing the window without a tray icon: the app quits instead of hiding");
        AskAppToQuit("close");
        return 0;
      }
      if (!close_to_tray_from_app_) {
        Debug("closing the window before the app sent windows_close_to_tray: "
              "hidden to the tray (the default of the setting)");
      }
      ::ShowWindow(window, SW_HIDE);
      if (events_ready_) {
        events_->OnHiddenToTray([] {}, [](const tayra::FlutterError& e) {
          Debug("hidden to tray not delivered: " + e.code());
        });
      }
      return 0;
    case WM_SETTINGCHANGE:
      if (lparam != 0 &&
          std::wcscmp(reinterpret_cast<const wchar_t*>(lparam),
                      L"ImmersiveColorSet") == 0 &&
          view_.has_value()) {
        bool from_default = false;
        if (TaskbarIsDark(&from_default) != dark_taskbar_) {
          if (auto error = BuildIcons()) {
            ReportError("tray icons for the new taskbar theme", *error);
          } else if (auto apply = ApplyTray()) {
            ReportError("tray icon for the new taskbar theme", *apply);
          }
        }
      }
      return std::nullopt;
    default:
      return std::nullopt;
  }
}

std::optional<std::string> WindowsShell::BuildIcons() {
  bool from_default = false;
  const bool dark = TaskbarIsDark(&from_default);
  if (from_default) {
    Debug("SystemUsesLightTheme is not set: the taskbar is taken as dark");
  }
  const int size = ::GetSystemMetrics(SM_CXSMICON);
  std::vector<uint32_t> base;
  if (auto error = AppIconPixels(size, &base)) return error;
  std::array<HICON, 5> fresh{};
  for (size_t i = 0; i < fresh.size(); ++i) {
    std::vector<uint32_t> pixels = base;
    tray_render::DrawBadge(pixels.data(), size,
                           static_cast<tray_render::Badge>(i), dark);
    fresh[i] = IconFromPixels(pixels, size);
    if (fresh[i] == nullptr) {
      const DWORD error = ::GetLastError();
      for (HICON icon : fresh) {
        if (icon != nullptr) ::DestroyIcon(icon);
      }
      return "CreateIconIndirect: " + Win32Text(error);
    }
  }
  DestroyIcons();
  icons_ = fresh;
  dark_taskbar_ = dark;
  return std::nullopt;
}

void WindowsShell::DestroyIcons() {
  for (HICON& icon : icons_) {
    if (icon != nullptr) ::DestroyIcon(icon);
    icon = nullptr;
  }
}

std::optional<std::string> WindowsShell::ApplyTray() {
  if (!view_.has_value()) return std::string("no tray view yet");
  if (icons_[0] == nullptr) {
    if (auto error = BuildIcons()) return error;
  }
  const auto index = static_cast<size_t>(view_->icon());
  NOTIFYICONDATAW data{};
  data.cbSize = sizeof(data);
  data.hWnd = window_;
  data.uID = kTrayIconId;
  data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
  data.uCallbackMessage = kTrayCallbackMessage;
  data.hIcon = icons_[index < icons_.size() ? index : 0];
  CopyField(data.szTip, view_->tooltip());
  if (tray_added_) {
    if (!::Shell_NotifyIconW(NIM_MODIFY, &data)) {
      return "Shell_NotifyIconW(NIM_MODIFY): " + Win32Text(::GetLastError());
    }
    return std::nullopt;
  }
  if (!::Shell_NotifyIconW(NIM_ADD, &data)) {
    // Панели задач ещё нет (запуск при входе в Windows раньше Проводника) — значок добавится по TaskbarCreated.
    return "Shell_NotifyIconW(NIM_ADD): " + Win32Text(::GetLastError()) +
           " (added again when the taskbar is created)";
  }
  data.uVersion = NOTIFYICON_VERSION_4;
  if (!::Shell_NotifyIconW(NIM_SETVERSION, &data)) {
    ReportError("tray icon version 4",
                "Shell_NotifyIconW(NIM_SETVERSION): " +
                    Win32Text(::GetLastError()));
  }
  tray_added_ = true;
  return std::nullopt;
}

void WindowsShell::RemoveTray() {
  if (!tray_added_) return;
  NOTIFYICONDATAW data{};
  data.cbSize = sizeof(data);
  data.hWnd = window_;
  data.uID = kTrayIconId;
  if (!::Shell_NotifyIconW(NIM_DELETE, &data)) {
    Debug("Shell_NotifyIconW(NIM_DELETE): " + Win32Text(::GetLastError()));
  }
  tray_added_ = false;
}

void WindowsShell::ShowMenu(int x, int y) {
  if (!view_.has_value()) return;
  HMENU menu = ::CreatePopupMenu();
  if (menu == nullptr) {
    ReportError("tray menu", "CreatePopupMenu: " + Win32Text(::GetLastError()));
    return;
  }
  const std::wstring open = Utf16FromUtf8(view_->open_label());
  const std::wstring quit = Utf16FromUtf8(view_->quit_label());
  std::wstring toggle;
  ::AppendMenuW(menu, MF_STRING, kMenuOpen, open.c_str());
  ::SetMenuDefaultItem(menu, kMenuOpen, FALSE);
  if (const std::string* label = view_->toggle_label()) {
    toggle = Utf16FromUtf8(*label);
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    ::AppendMenuW(menu,
                  MF_STRING | (view_->toggle_enabled() ? MF_ENABLED : MF_GRAYED),
                  kMenuToggle, toggle.c_str());
  }
  ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  ::AppendMenuW(menu, MF_STRING, kMenuQuit, quit.c_str());
  // Без этого меню трея не закрывается щелчком мимо него (известное поведение TrackPopupMenu).
  ::SetForegroundWindow(window_);
  UINT flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON;
  flags |= ::GetSystemMetrics(SM_MENUDROPALIGNMENT) != 0 ? TPM_RIGHTALIGN
                                                          : TPM_LEFTALIGN;
  const BOOL command = ::TrackPopupMenuEx(menu, flags, x, y, window_, nullptr);
  ::PostMessageW(window_, WM_NULL, 0, 0);
  ::DestroyMenu(menu);
  switch (command) {
    case kMenuOpen:
      ShowAndActivate("tray menu");
      break;
    case kMenuToggle:
      SendCommand("toggle");
      break;
    case kMenuQuit:
      // «Закрыть приложение»: интерфейс отключает VPN этого пользователя через службу и затем вызывает Quit (служба
      // TayraVpn остаётся запущенной — это служба Windows).
      Debug("quit from the tray menu: the app disconnects the vpn, then quits");
      AskAppToQuit("quit");
      break;
    default:
      break;
  }
}

tayra::ErrorOr<tayra::ShellStart> WindowsShell::Start() {
  std::wstring path(MAX_PATH, L'\0');
  for (;;) {
    const DWORD n = ::GetModuleFileNameW(nullptr, path.data(),
                                         static_cast<DWORD>(path.size()));
    if (n == 0) {
      return tayra::FlutterError("shell_unavailable",
                                 "GetModuleFileNameW: " +
                                     Win32Text(::GetLastError()));
    }
    if (n < path.size()) {
      path.resize(n);
      break;
    }
    if (path.size() >= 32768) {
      return tayra::FlutterError("shell_unavailable",
                                 "GetModuleFileNameW: the path is too long");
    }
    path.resize(path.size() * 2);
  }
  events_ready_ = true;
  return tayra::ShellStart(start_hidden_, Utf8FromUtf16(path.c_str()));
}

std::optional<tayra::FlutterError> WindowsShell::SetTray(
    const tayra::TrayView& view) {
  view_ = view;
  if (auto error = ApplyTray()) {
    return tayra::FlutterError("tray_unavailable", *error);
  }
  return std::nullopt;
}

std::optional<tayra::FlutterError> WindowsShell::SetCloseToTray(bool enabled) {
  close_to_tray_ = enabled;
  close_to_tray_from_app_ = true;
  return std::nullopt;
}

std::optional<tayra::FlutterError> WindowsShell::Quit() {
  Debug("the app asked to quit (the vpn of this user is disconnected or not its own)");
  QuitNow();
  return std::nullopt;
}

std::optional<tayra::FlutterError> WindowsShell::ShowWindow() {
  ShowAndActivate("the app asked");
  return std::nullopt;
}

std::optional<tayra::FlutterError> WindowsShell::Notify(
    const std::string& title, const std::string& body) {
  if (!tray_added_) {
    return tayra::FlutterError(
        "tray_unavailable",
        "no tray icon: notifications come from the tray icon");
  }
  NOTIFYICONDATAW data{};
  data.cbSize = sizeof(data);
  data.hWnd = window_;
  data.uID = kTrayIconId;
  data.uFlags = NIF_INFO;
  CopyField(data.szInfoTitle, title);
  // Пустой текст убрал бы уведомление вместо показа: интерфейс всегда даёт текст, здесь — проверка.
  CopyField(data.szInfo, body.empty() ? title : body);
  data.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
  if (!::Shell_NotifyIconW(NIM_MODIFY, &data)) {
    return tayra::FlutterError("tray_unavailable",
                               "Shell_NotifyIconW(NIF_INFO): " +
                                   Win32Text(::GetLastError()));
  }
  return std::nullopt;
}

tayra::ErrorOr<tayra::RunEntry> WindowsShell::ReadRunEntry(
    const std::string& name) {
  const std::wstring value_name = Utf16FromUtf8(name);
  DWORD bytes = 0;
  LSTATUS status = ::RegGetValueW(HKEY_CURRENT_USER, kRunKey,
                                  value_name.c_str(), RRF_RT_REG_SZ, nullptr,
                                  nullptr, &bytes);
  std::optional<std::string> command;
  if (status == ERROR_SUCCESS) {
    std::wstring buffer(bytes / sizeof(wchar_t) + 1, L'\0');
    bytes = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
    status = ::RegGetValueW(HKEY_CURRENT_USER, kRunKey, value_name.c_str(),
                            RRF_RT_REG_SZ, nullptr, buffer.data(), &bytes);
    if (status != ERROR_SUCCESS) {
      return tayra::FlutterError("autostart_unavailable",
                                 "RegGetValueW (run entry): " +
                                     Win32Text(static_cast<DWORD>(status)));
    }
    command = Utf8FromUtf16(buffer.c_str());
  } else if (status != ERROR_FILE_NOT_FOUND) {
    return tayra::FlutterError("autostart_unavailable",
                               "RegGetValueW (run entry): " +
                                   Win32Text(static_cast<DWORD>(status)));
  }
  // «Диспетчер задач» → «Автозагрузка» хранит выключение в StartupApproved\Run: первый байт нечётный (0x03, 0x07) —
  // выключено. Это не описано Microsoft, но так ведёт себя Windows 10 и 11; нет записи — включено.
  bool disabled = false;
  BYTE approved[64] = {};
  DWORD approved_size = sizeof(approved);
  status = ::RegGetValueW(HKEY_CURRENT_USER, kStartupApprovedKey,
                          value_name.c_str(), RRF_RT_REG_BINARY, nullptr,
                          approved, &approved_size);
  if (status == ERROR_SUCCESS) {
    disabled = approved_size >= 1 && (approved[0] & 1) != 0;
  } else if (status != ERROR_FILE_NOT_FOUND) {
    ReportError("autostart: task manager state",
                "RegGetValueW (StartupApproved): " +
                    Win32Text(static_cast<DWORD>(status)) +
                    "; shown as not turned off");
  }
  tayra::RunEntry entry(disabled);
  if (command.has_value()) entry.set_command(*command);
  return entry;
}

std::optional<tayra::FlutterError> WindowsShell::WriteRunEntry(
    const std::string& name, const std::string* command) {
  const std::wstring value_name = Utf16FromUtf8(name);
  LSTATUS status;
  if (command == nullptr) {
    status = ::RegDeleteKeyValueW(HKEY_CURRENT_USER, kRunKey,
                                  value_name.c_str());
    if (status == ERROR_FILE_NOT_FOUND) status = ERROR_SUCCESS;
  } else {
    const std::wstring value = Utf16FromUtf8(*command);
    status = ::RegSetKeyValueW(
        HKEY_CURRENT_USER, kRunKey, value_name.c_str(), REG_SZ, value.c_str(),
        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
  }
  if (status != ERROR_SUCCESS) {
    return tayra::FlutterError(
        "autostart_unavailable",
        std::string(command == nullptr ? "RegDeleteKeyValueW" : "RegSetKeyValueW") +
            ": " + Win32Text(static_cast<DWORD>(status)));
  }
  return std::nullopt;
}
