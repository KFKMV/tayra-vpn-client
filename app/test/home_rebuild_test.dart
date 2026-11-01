// Главный экран и зависания (docs/07, «Зависания интерфейса»): время подключения не перестраивает экран каждую
// секунду; «Подключить», пока лента готовится, видно и не нажимается второй раз.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/screens/home_screen.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

void main() {
  testWidgets(
    'connected: only the time is rebuilt every second, not the screen',
    (tester) async {
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        savedFeed: utf8.encode(contract('native-v1-app-trojan-pinned')),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      final since = DateTime.now().millisecondsSinceEpoch - 5000;
      h.services.vpn.onStatus(vpnStatus(VpnStateKind.connected, since: since));
      await tester.pump();
      final place = tester.widget(find.byKey(const Key('place-label')));
      final state = tester.widget(find.byKey(const Key('vpn-state')));
      final time = tester.widget(find.byKey(const Key('vpn-time')));
      for (var i = 0; i < 3; i++) {
        await tester.pump(const Duration(seconds: 1));
      }
      // Время перестроено своим таймером; строки экрана — те же виджеты (экран не перестраивался).
      expect(
        identical(tester.widget(find.byKey(const Key('vpn-time'))), time),
        isFalse,
      );
      expect(
        identical(tester.widget(find.byKey(const Key('place-label'))), place),
        isTrue,
      );
      expect(
        identical(tester.widget(find.byKey(const Key('vpn-state'))), state),
        isTrue,
      );
      expect(find.byType(ElapsedTime), findsOneWidget);
    },
  );

  test('elapsed time format', () {
    expect(ElapsedTime.format(const Duration(seconds: 5)), '00:00:05');
    expect(
      ElapsedTime.format(const Duration(hours: 26, minutes: 3, seconds: 9)),
      '26:03:09',
    );
  });

  testWidgets(
    'connect while the feed is prepared: progress, no second connect',
    (tester) async {
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        savedFeed: utf8.encode(contract('native-v1-app-trojan-pinned')),
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      final gate = h.bridge.refreshGate = Completer<void>();
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pump();
      expect(find.byKey(const Key('vpn-preparing')), findsOneWidget);
      expect(
        find.text('Connecting: getting the connection settings…'),
        findsOneWidget,
      );
      final button = tester.widget<FilledButton>(
        find.byKey(const Key('vpn-toggle')),
      );
      expect(button.onPressed, isNull);
      // Второе нажатие, пока готовится лента, ничего не запускает.
      await tester.tap(
        find.byKey(const Key('vpn-toggle')),
        warnIfMissed: false,
      );
      await tester.pump();
      expect(h.bridge.calls.where((c) => c == 'connect'), isEmpty);
      gate.complete();
      await tester.pumpAndSettle();
      expect(h.bridge.calls.where((c) => c == 'connect'), hasLength(1));
      expect(find.byKey(const Key('vpn-preparing')), findsNothing);
      expect(
        h.services.log.entries.any(
          (e) => e.message.startsWith('connect: the feed was prepared in'),
        ),
        isTrue,
      );
    },
  );
}
