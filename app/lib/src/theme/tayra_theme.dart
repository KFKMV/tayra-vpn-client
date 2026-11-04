import 'package:flutter/material.dart';

/// Палитра Tayra — токены VPN-system `web/packages/tokens/tokens.css` (решение 23.10.2026, docs/14 «Тема»):
/// светлая тема кремовая, тёмная — тёплый «мех», акцент — янтарь с тёмным текстом на нём.
abstract final class TayraColors {
  static const amber = Color(0xFFF2B544);
  static const amberStrong = Color(0xFFE8A733);
  static const fur = Color(0xFF231B16);

  // Светлая тема.
  static const lightSurface0 = Color(0xFFF6F1E8);
  static const lightSurface1 = Color(0xFFFFFDF8);
  static const lightSurface2 = Color(0xFFF1E9DC);
  static const lightBorder = Color(0xFF8F8172);
  static const lightTextSecondary = Color(0xFF5A4C40);
  static const lightLink = Color(0xFF8A5A0F);
  static const lightCritical = Color(0xFFB23A33);
  static const lightWarningBg = Color(0xFFFBF0D9);
  static const lightCriticalBg = Color(0xFFFBE5E3);

  // Тёмная тема.
  static const darkSurface0 = Color(0xFF17120F);
  static const darkSurface1 = Color(0xFF221A15);
  static const darkSurface2 = Color(0xFF2B211B);
  static const darkBorder = Color(0xFF85766A);
  static const darkText = Color(0xFFF5ECDF);
  static const darkTextSecondary = Color(0xFFCDBEA8);
  static const darkCritical = Color(0xFFF08A83);
  static const darkWarningBg = Color(0xFF33281A);
  static const darkCriticalBg = Color(0xFF36201D);
}

// Контейнеры плашек заданы явно: без них ColorScheme берёт primary/secondary/error, и текст плашки (onSurface) на
// янтаре тёмной темы был 1.6:1, на ссылочном коричневом светлой — 2.9:1 (полевой отчёт 26.10.2026). Пары — токены
// tokens.css (--accent/--accent-ink, --warning-bg, --critical-bg с --text-primary), контраст не ниже WCAG AA (4.5:1)
// проверяет test/theme_test.dart: primaryContainer — янтарь с мехом (9.3:1, обе темы), secondaryContainer — 15.0:1 и
// 12.3:1, errorContainer — 14.1:1 и 13.0:1.

ThemeData tayraLightTheme() => _theme(
  const ColorScheme(
    brightness: Brightness.light,
    primary: TayraColors.amber,
    onPrimary: TayraColors.fur,
    secondary: TayraColors.lightLink,
    onSecondary: TayraColors.lightSurface1,
    primaryContainer: TayraColors.amber,
    onPrimaryContainer: TayraColors.fur,
    secondaryContainer: TayraColors.lightWarningBg,
    onSecondaryContainer: TayraColors.fur,
    errorContainer: TayraColors.lightCriticalBg,
    onErrorContainer: TayraColors.fur,
    error: TayraColors.lightCritical,
    onError: TayraColors.lightSurface1,
    surface: TayraColors.lightSurface0,
    onSurface: TayraColors.fur,
    onSurfaceVariant: TayraColors.lightTextSecondary,
    surfaceContainer: TayraColors.lightSurface2,
    surfaceContainerHigh: TayraColors.lightSurface1,
    outline: TayraColors.lightBorder,
  ),
);

ThemeData tayraDarkTheme() => _theme(
  const ColorScheme(
    brightness: Brightness.dark,
    primary: TayraColors.amber,
    onPrimary: TayraColors.fur,
    secondary: TayraColors.amber,
    onSecondary: TayraColors.fur,
    primaryContainer: TayraColors.amber,
    onPrimaryContainer: TayraColors.fur,
    secondaryContainer: TayraColors.darkWarningBg,
    onSecondaryContainer: TayraColors.darkText,
    errorContainer: TayraColors.darkCriticalBg,
    onErrorContainer: TayraColors.darkText,
    error: TayraColors.darkCritical,
    onError: TayraColors.fur,
    surface: TayraColors.darkSurface0,
    onSurface: TayraColors.darkText,
    onSurfaceVariant: TayraColors.darkTextSecondary,
    surfaceContainer: TayraColors.darkSurface2,
    surfaceContainerHigh: TayraColors.darkSurface1,
    outline: TayraColors.darkBorder,
  ),
);

/// Текст-акцент (текстовые и контурные кнопки, ссылки, заголовки разделов): в светлой теме —
/// тёмный янтарь [TayraColors.lightLink] (5.3:1 на кремовом фоне), а не янтарь [TayraColors.amber] — тот на кремовом
/// фоне 1.6:1 и «сливается» (проверка владельца на Windows 03.11.2026). В тёмной теме — янтарь (10:1 на «мехе»).
/// Янтарь светлой темы остаётся на заливках: большая кнопка, FilledButton, переключатели, индикаторы.
Color accentText(ColorScheme scheme) => scheme.brightness == Brightness.light
    ? TayraColors.lightLink
    : TayraColors.amber;

ThemeData _theme(ColorScheme scheme) {
  final accent = accentText(scheme);
  final base = ThemeData(colorScheme: scheme);
  final rounded = RoundedRectangleBorder(
    borderRadius: BorderRadius.circular(16),
  );
  return base.copyWith(
    // Карточки — светлее фона, со скруглением и тонкой рамкой: разделы экрана видны, а не «текст на пустом фоне».
    cardTheme: CardThemeData(
      color: scheme.surfaceContainerHigh,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      margin: const EdgeInsets.symmetric(vertical: 6),
      shape: rounded.copyWith(
        side: BorderSide(color: scheme.outline.withValues(alpha: 0.25)),
      ),
    ),
    dividerTheme: DividerThemeData(
      color: scheme.outline.withValues(alpha: 0.25),
    ),
    listTileTheme: ListTileThemeData(iconColor: scheme.onSurfaceVariant),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(foregroundColor: accent),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: accent,
        side: BorderSide(color: accent.withValues(alpha: 0.6)),
        minimumSize: const Size(0, 44),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(minimumSize: const Size(0, 44)),
    ),
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: scheme.primary,
      linearTrackColor: scheme.surfaceContainer,
    ),
  );
}

/// Режим темы по значению локальной настройки `theme_mode` (local_settings.dart).
ThemeMode themeModeOf(String value) => switch (value) {
  'light' => ThemeMode.light,
  'dark' => ThemeMode.dark,
  'system' => ThemeMode.system,
  // Значение проверяет LocalSettingsStore: сюда попадают только варианты спецификации.
  _ => throw ArgumentError('theme_mode "$value" is not a known option'),
};
