// Нижний отступ прокручиваемых экранов (полевой отчёт 0.1.4): приложение рисует под системными панелями (edge-to-edge),
// и последняя строка экрана не должна уходить под панель навигации — отступ даёт screenPadding (widgets/common.dart).
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';

import 'harness.dart';

void main() {
  testWidgets(
    '“Background work”: the last line stays above the system navigation bar',
    (tester) async {
      // Панель навигации 48 dp: у тестового экрана devicePixelRatio 3, отступы — в физических пикселях.
      final ratio = tester.view.devicePixelRatio;
      tester.view.padding = FakeViewPadding(bottom: 48 * ratio);
      tester.view.viewPadding = FakeViewPadding(bottom: 48 * ratio);
      addTearDown(tester.view.reset);
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'en'},
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('open-background')),
        200,
      );
      await tester.tap(find.byKey(const Key('open-background')));
      await tester.pumpAndSettle();

      final list = find.byType(ListView).last;
      expect(
        (tester.widget<ListView>(list).padding! as EdgeInsets).bottom,
        8 + 48,
      );
      // Прокрутка до конца: последняя строка (переключатель «Проверять подключение во сне») — над панелью навигации.
      await tester.drag(list, const Offset(0, -2000));
      await tester.pumpAndSettle();
      final last = tester.getRect(
        find.byKey(const Key('vpn_checks_while_asleep')),
      );
      final screen = tester.view.physicalSize.height / ratio;
      expect(last.bottom, lessThanOrEqualTo(screen - 48));
    },
  );

  // Каждый прокручиваемый список экранов берёт отступы из screenPadding: новый экран без него снова ушёл бы под
  // панель навигации. Исключение — список с shrinkWrap внутри SafeArea (лист выбора протокола).
  test('every ListView of the screens takes screenPadding', () {
    final start = RegExp(r'ListView(\.builder)?\($');
    var found = 0;
    for (final f in Directory('lib/src/screens').listSync().whereType<File>()) {
      final lines = f.readAsLinesSync();
      for (var i = 0; i < lines.length - 1; i++) {
        if (!start.hasMatch(lines[i])) continue;
        found++;
        final next = lines[i + 1].trim();
        if (next.startsWith('shrinkWrap: true')) continue;
        expect(
          next,
          startsWith('padding: screenPadding('),
          reason: '${f.path}:${i + 1}: ListView without screenPadding',
        );
      }
    }
    expect(found, greaterThan(15), reason: 'the scan missed the screens');
  });
}
