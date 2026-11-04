// Контраст плашек в обеих темах (полевой отчёт 26.10.2026: светлый текст на янтаре): текст и кнопки плашек — цветом
// «на контейнере», пары не ниже WCAG AA для обычного текста (4.5:1).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/theme/tayra_theme.dart';

import 'harness.dart';

void main() {
  for (final (name, theme) in [
    ('light', tayraLightTheme()),
    ('dark', tayraDarkTheme()),
  ]) {
    test('$name theme: banner containers and their text are at least AA', () {
      final s = theme.colorScheme;
      for (final (pair, bg, fg) in [
        ('primary', s.primaryContainer, s.onPrimaryContainer),
        ('secondary', s.secondaryContainer, s.onSecondaryContainer),
        ('error', s.errorContainer, s.onErrorContainer),
        ('primary button', s.onPrimaryContainer, s.primaryContainer),
        ('surface', s.surface, s.onSurface),
      ]) {
        expect(
          contrastRatio(fg, bg),
          greaterThanOrEqualTo(4.5),
          reason: '$name $pair: ${contrastRatio(fg, bg)}',
        );
      }
      // Текст-акцент (текстовые кнопки, ссылки, заголовки разделов) читается на фоне и на карточке: в светлой теме
      // янтарь на кремовом был 1.6:1 (проверка владельца 03.11.2026).
      final accent = accentText(s);
      for (final (bg, what) in [
        (s.surface, 'surface'),
        (s.surfaceContainerHigh, 'card'),
      ]) {
        expect(
          contrastRatio(accent, bg),
          greaterThanOrEqualTo(4.5),
          reason: '$name accent text on $what: ${contrastRatio(accent, bg)}',
        );
      }
      final textButton = theme.textButtonTheme.style!.foregroundColor!.resolve(
        <WidgetState>{},
      );
      expect(textButton, accent);
      // Плашки не берут контейнеры по умолчанию (primary, secondary, error): в тёмной теме это был светлый текст на
      // янтаре.
      expect(s.secondaryContainer, isNot(s.secondary));
    });
  }
}
