#ifndef RUNNER_TRAY_ICON_RENDER_H_
#define RUNNER_TRAY_ICON_RENDER_H_

#include <cstdint>

// Знак состояния VPN на значке трея (docs/08-windows-architecture.md, «Трей, автозапуск и уведомления (W3)»): поверх
// значка приложения в правом нижнем углу — круг, кольцо или квадрат своего цвета с обводкой цвета панели задач, чтобы
// знак отделялся от значка и на светлой, и на тёмной панели. Состояния различаются и формой, а не только цветом.
// Чистый код без Windows: его можно собрать и проверить где угодно.
namespace tray_render {

// Тот же порядок, что TrayIcon в pigeons/windows_shell_api.dart.
enum class Badge {
  kConnected = 0,     // зелёный круг
  kConnecting = 1,    // жёлтое кольцо
  kDisconnected = 2,  // серый круг
  kFailed = 3,        // красный круг с белой полосой
  kHolding = 4,       // красный квадрат: интернет закрыт (kill switch)
};

// Рисует знак [badge] на картинке [pixels] размером [size]×[size] (строки сверху вниз, 0xAARRGGBB — в памяти BGRA,
// альфа не умножена на цвет, как у значков Windows). [dark_taskbar] — тёмная панель задач (обводка тёмная).
void DrawBadge(uint32_t* pixels, int size, Badge badge, bool dark_taskbar);

}  // namespace tray_render

#endif  // RUNNER_TRAY_ICON_RENDER_H_
