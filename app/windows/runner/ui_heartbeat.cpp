#include "ui_heartbeat.h"

#include <atomic>
#include <cwchar>

namespace {

std::atomic<bool> g_running{false};
std::atomic<uint64_t> g_beat{0};
std::atomic<uint32_t> g_message{0};
std::atomic<HWND> g_window{nullptr};
std::atomic<bool> g_dispatching{false};

// Названия частых сообщений; остальные — числом.
const wchar_t* MessageName(UINT message) {
  switch (message) {
    case WM_TIMER:
      return L"WM_TIMER";
    case WM_PAINT:
      return L"WM_PAINT";
    case WM_SIZE:
      return L"WM_SIZE";
    case WM_MOUSEMOVE:
      return L"WM_MOUSEMOVE";
    case WM_LBUTTONDOWN:
      return L"WM_LBUTTONDOWN";
    case WM_LBUTTONUP:
      return L"WM_LBUTTONUP";
    case WM_KEYDOWN:
      return L"WM_KEYDOWN";
    case WM_CHAR:
      return L"WM_CHAR";
    case WM_NCLBUTTONDOWN:
      return L"WM_NCLBUTTONDOWN";
    case WM_SYSCOMMAND:
      return L"WM_SYSCOMMAND";
    case WM_CLOSE:
      return L"WM_CLOSE";
    case WM_NULL:
      return L"WM_NULL";
    default:
      return message >= WM_APP     ? L"an application message"
             : message >= WM_USER  ? L"a user message"
                                   : L"a window message";
  }
}

}  // namespace

namespace ui_heartbeat {

void Started() { g_running.store(true); }

void Beat() { g_beat.fetch_add(1, std::memory_order_relaxed); }

void Dispatching(const MSG& msg) {
  g_message.store(msg.message, std::memory_order_relaxed);
  g_window.store(msg.hwnd, std::memory_order_relaxed);
  g_dispatching.store(true, std::memory_order_release);
}

void Dispatched() { g_dispatching.store(false, std::memory_order_release); }

}  // namespace ui_heartbeat

uint64_t TayraUiHeartbeat() {
  if (!g_running.load()) return kHeartbeatNotRunning;
  return g_beat.load(std::memory_order_relaxed);
}

int32_t TayraUiPlace(wchar_t* buffer, int32_t capacity) {
  if (buffer == nullptr || capacity < 2) return 0;
  int written;
  if (!g_dispatching.load(std::memory_order_acquire)) {
    // Не внутри DispatchMessage: ожидание GetMessage (сюда попадают и сообщения, отправленные из других потоков) или
    // код раннера вне цикла.
    written = std::swprintf(buffer, static_cast<size_t>(capacity),
                            L"no dispatched window message (GetMessage or the runner outside the loop)");
  } else {
    const UINT message = g_message.load(std::memory_order_relaxed);
    wchar_t window_class[64] = L"no window";
    HWND window = g_window.load(std::memory_order_relaxed);
    // GetClassNameW из другого потока сообщений окну не шлёт: безопасно, пока главный поток стоит.
    if (window != nullptr &&
        ::GetClassNameW(window, window_class, 64) == 0) {
      std::swprintf(window_class, 64, L"a window that is gone");
    }
    written = std::swprintf(buffer, static_cast<size_t>(capacity),
                            L"window message %ls (0x%04X) to %ls",
                            MessageName(message), message, window_class);
  }
  return written < 0 ? 0 : written;
}
