#include "tray_icon_render.h"

#include <algorithm>
#include <cmath>

namespace tray_render {

namespace {

struct Color {
  double a, r, g, b;  // 0..1, не умножены на альфу
};

Color FromArgb(uint32_t v) {
  return {((v >> 24) & 0xFF) / 255.0, ((v >> 16) & 0xFF) / 255.0,
          ((v >> 8) & 0xFF) / 255.0, (v & 0xFF) / 255.0};
}

uint32_t ToArgb(const Color& c) {
  auto byte = [](double x) {
    return static_cast<uint32_t>(std::lround(std::clamp(x, 0.0, 1.0) * 255.0));
  };
  return (byte(c.a) << 24) | (byte(c.r) << 16) | (byte(c.g) << 8) | byte(c.b);
}

// Цвета знаков (близки к цветам состояний интерфейса): различимы на светлой и тёмной панели, вместе с формой.
constexpr uint32_t kGreen = 0xFF2EA043;
constexpr uint32_t kAmber = 0xFFE3A008;
constexpr uint32_t kGrey = 0xFF8B949E;
constexpr uint32_t kRed = 0xFFD1242F;
constexpr uint32_t kWhite = 0xFFFFFFFF;
// Обводка — цвет панели задач Windows 11 (тёмная #202020, светлая #F3F3F3).
constexpr uint32_t kRingDark = 0xFF202020;
constexpr uint32_t kRingLight = 0xFFF3F3F3;

// Цвет знака в точке (x, y) относительно центра знака; r — радиус знака, ring — толщина обводки. Прозрачно — альфа 0.
Color Sample(Badge badge, double x, double y, double r, double ring,
             uint32_t ring_color) {
  const Color none{0, 0, 0, 0};
  const double d = std::sqrt(x * x + y * y);
  switch (badge) {
    case Badge::kHolding: {
      const double half = r * 0.86;
      const double m = std::max(std::abs(x), std::abs(y));
      if (m <= half) return FromArgb(kRed);
      if (m <= half + ring) return FromArgb(ring_color);
      return none;
    }
    case Badge::kConnecting: {
      const double width = std::max(r * 0.42, 1.0);
      if (d <= r && d >= r - width) return FromArgb(kAmber);
      if (d <= r + ring) return FromArgb(ring_color);
      return none;
    }
    case Badge::kFailed:
      if (d <= r) {
        if (std::abs(y) <= r * 0.24 && std::abs(x) <= r * 0.62) {
          return FromArgb(kWhite);
        }
        return FromArgb(kRed);
      }
      if (d <= r + ring) return FromArgb(ring_color);
      return none;
    case Badge::kConnected:
    case Badge::kDisconnected:
      if (d <= r) {
        return FromArgb(badge == Badge::kConnected ? kGreen : kGrey);
      }
      if (d <= r + ring) return FromArgb(ring_color);
      return none;
  }
  return none;
}

// Наложение src поверх dst (обычное «over» с неумноженной альфой).
Color Over(const Color& src, const Color& dst) {
  const double a = src.a + dst.a * (1 - src.a);
  if (a <= 0) return {0, 0, 0, 0};
  auto mix = [&](double s, double d) {
    return (s * src.a + d * dst.a * (1 - src.a)) / a;
  };
  return {a, mix(src.r, dst.r), mix(src.g, dst.g), mix(src.b, dst.b)};
}

}  // namespace

void DrawBadge(uint32_t* pixels, int size, Badge badge, bool dark_taskbar) {
  if (pixels == nullptr || size < 8) return;
  // Знак — точка около 3/8 стороны значка в правом нижнем углу (16 px — круг 6 px с обводкой 1 px): логотип остаётся
  // виден. Было 9/16 — знак закрывал почти весь логотип (проверка владельца 03.11.2026).
  const double ring = std::max(1.0, size / 16.0);
  const double r = size * 6.0 / 32.0;
  const double cx = size - r - ring;
  const double cy = size - r - ring;
  const uint32_t ring_color = dark_taskbar ? kRingDark : kRingLight;
  constexpr int kSub = 4;  // сглаживание: 4×4 выборки на пиксель
  const int from = std::max(0, static_cast<int>(std::floor(cx - r - ring - 1)));
  for (int py = from; py < size; ++py) {
    for (int px = from; px < size; ++px) {
      Color sum{0, 0, 0, 0};
      for (int sy = 0; sy < kSub; ++sy) {
        for (int sx = 0; sx < kSub; ++sx) {
          const double x = px + (sx + 0.5) / kSub - cx;
          const double y = py + (sy + 0.5) / kSub - cy;
          const Color c = Sample(badge, x, y, r, ring, ring_color);
          sum.a += c.a;
          sum.r += c.r * c.a;
          sum.g += c.g * c.a;
          sum.b += c.b * c.a;
        }
      }
      if (sum.a <= 0) continue;
      const Color badge_px{sum.a / (kSub * kSub), sum.r / sum.a, sum.g / sum.a,
                           sum.b / sum.a};
      uint32_t& out = pixels[py * size + px];
      out = ToArgb(Over(badge_px, FromArgb(out)));
    }
  }
}

}  // namespace tray_render
