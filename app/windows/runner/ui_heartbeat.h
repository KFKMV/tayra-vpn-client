#ifndef RUNNER_UI_HEARTBEAT_H_
#define RUNNER_UI_HEARTBEAT_H_

#include <windows.h>

#include <cstdint>

// Пульс главного потока интерфейса для слежения за зависаниями (app/lib/src/platform/windows/main_thread_watch.dart;
// docs/07, «Зависания интерфейса»): таймер окна раннера раз в kHeartbeatMs увеличивает счётчик, цикл сообщений помнит,
// какое сообщение окна сейчас обрабатывается. Читает это изолят Dart из своего потока через функции TayraUiHeartbeat и
// TayraUiPlace (экспорт Tayra.exe, dart:ffi): так остановка главного потока видна, пока она идёт.
namespace ui_heartbeat {

// Шаг пульса (MainThreadWatchdog.beatEvery в main_thread_watch.dart — то же значение).
constexpr UINT kHeartbeatMs = 250;

// Номер таймера пульса у окна раннера.
constexpr UINT_PTR kHeartbeatTimer = 0x7461;

// Таймер пульса поставлен: до этого (и если SetTimer отказал) TayraUiHeartbeat отвечает kNotRunning.
void Started();

// Тик таймера пульса (WM_TIMER kHeartbeatTimer, главный поток).
void Beat();

// Цикл сообщений: сообщение msg передаётся окну (DispatchMessage) и обработано.
void Dispatching(const MSG& msg);
void Dispatched();

}  // namespace ui_heartbeat

// Пульса нет: таймер не поставлен (слежение тогда пишет в журнал, что не работает, а не «зависание»).
constexpr uint64_t kHeartbeatNotRunning = UINT64_MAX;

extern "C" {
// Счётчик пульса главного потока или kHeartbeatNotRunning. Можно звать из любого потока.
__declspec(dllexport) uint64_t TayraUiHeartbeat();

// Где сейчас главный поток: «window message WM_TIMER (0x0113) to FLUTTERVIEW» в buffer (UTF-16, capacity знаков с
// нулём). Ответ — число знаков без нуля, 0 — места нет. Можно звать из любого потока.
__declspec(dllexport) int32_t TayraUiPlace(wchar_t* buffer, int32_t capacity);
}

#endif  // RUNNER_UI_HEARTBEAT_H_
