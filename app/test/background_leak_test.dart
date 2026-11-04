// «Работа в фоне» (батарея, «Проверять подключение во сне») и «Защита от утечек» (постоянная VPN и блокировка без VPN):
// экраны из настроек, тексты en и ru, кнопки системных настроек и передача настройки службе :vpn.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

Future<Harness> _settings(WidgetTester tester, {String lang = 'en'}) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': lang},
  );
  h.services.vpn.syncServiceSettings(h.services.settings);
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-settings')));
  await tester.pumpAndSettle();
  return h;
}

Future<void> _open(WidgetTester tester, String key) async {
  await tester.scrollUntilVisible(find.byKey(Key(key)), 200);
  await tester.tap(find.byKey(Key(key)));
  await tester.pumpAndSettle();
}

void main() {
  for (final (lang, title, seven, one, off) in [
    ('en', 'Log retention', '7 days', '1 day', 'Memory only'),
    ('ru', 'Срок хранения журнала', '7 дней', '1 день', 'Только в памяти'),
  ]) {
    testWidgets(
      'log retention ($lang): "memory only" by default, chosen on the support screen and sent to the service',
      (tester) async {
        final h = await _settings(tester, lang: lang);
        await _open(tester, 'open-support');
        expect(h.services.settings.value('log_retention_days'), '0');
        expect(h.bridge.serviceSettings.single.logRetentionDays, 0);
        await tester.scrollUntilVisible(find.text(title), 200);
        expect(find.text(title), findsOneWidget);
        await tester.scrollUntilVisible(
          find.byKey(const Key('log_retention_days-1')),
          200,
        );
        await tester.ensureVisible(
          find.byKey(const Key('log_retention_days-1')),
        );
        await tester.pumpAndSettle();
        expect(find.text(seven), findsOneWidget);
        expect(find.text(off), findsOneWidget);
        await tester.tap(find.text(one));
        await tester.pumpAndSettle();
        expect(h.services.settings.value('log_retention_days'), '1');
        expect(h.bridge.serviceSettings.last.logRetentionDays, 1);
        expect(h.bridge.serviceSettings.last.checksWhileAsleep, isFalse);
      },
    );
  }

  testWidgets(
    'checks while asleep: off by default, written explicitly and sent to the service',
    (tester) async {
      final h = await _settings(tester);
      // Значение по умолчанию записано при первом запуске и передано службе.
      expect(h.services.settings.value('vpn_checks_while_asleep'), 'false');
      expect(h.bridge.serviceSettings.single.checksWhileAsleep, isFalse);
      await _open(tester, 'open-background');
      expect(find.text('Background work'), findsWidgets);
      expect(
        find.text(
          'Battery optimization is enabled. Android may delay checks or stop VPN in the background.',
        ),
        findsOneWidget,
      );
      await tester.scrollUntilVisible(
        find.byKey(const Key('vpn_checks_while_asleep')),
        200,
      );
      await tester.ensureVisible(
        find.byKey(const Key('vpn_checks_while_asleep')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('vpn_checks_while_asleep')));
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('vpn_checks_while_asleep'), isTrue);
      expect(h.bridge.serviceSettings.last.checksWhileAsleep, isTrue);
    },
  );

  testWidgets(
    'block checks: on by default, written explicitly, sent to the service and can be turned off',
    (tester) async {
      final h = await _settings(tester);
      expect(h.services.settings.value('vpn_block_checks'), 'true');
      expect(h.bridge.serviceSettings.single.blockChecks, isTrue);
      await _open(tester, 'open-background');
      await tester.scrollUntilVisible(
        find.byKey(const Key('vpn_block_checks')),
        200,
      );
      await tester.pumpAndSettle();
      expect(find.text('Check why a connection is failing'), findsOneWidget);
      await tester.tap(find.byKey(const Key('vpn_block_checks')));
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('vpn_block_checks'), isFalse);
      expect(h.bridge.serviceSettings.last.blockChecks, isFalse);
      // Другая настройка службы не меняется.
      expect(h.bridge.serviceSettings.last.checksWhileAsleep, isFalse);
    },
  );

  testWidgets(
    'battery optimization: the system window only by the button after the explanation',
    (tester) async {
      final h = await _settings(tester);
      await _open(tester, 'open-background');
      expect(h.platform.systemScreens, isEmpty);
      expect(
        find.textContaining('Android will ask whether Tayra may run'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('battery-allow')));
      await tester.pumpAndSettle();
      expect(h.platform.systemScreens, ['battery-request']);
    },
  );

  testWidgets('already allowed: no button, the state says so', (tester) async {
    final h = await harness(
      token: 't',
      device: deviceRecord(),
      settings: {'language': 'en'},
    );
    h.platform.battery = BatteryStatus(
      ignoringOptimizations: true,
      samsung: false,
      powerSaveMode: true,
    );
    await tester.pumpWidget(TayraApp(services: h.services));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('open-settings')));
    await tester.pumpAndSettle();
    await _open(tester, 'open-background');
    expect(find.byKey(const Key('battery-allow')), findsNothing);
    expect(find.byKey(const Key('battery-power-save')), findsOneWidget);
    expect(
      find.textContaining('Battery optimization is disabled for Tayra'),
      findsOneWidget,
    );
  });

  testWidgets(
    'Samsung (ru): sleeping apps path; the app details fallback is visible',
    (tester) async {
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'ru'},
      );
      h.platform.battery = BatteryStatus(
        ignoringOptimizations: false,
        samsung: true,
        powerSaveMode: false,
      );
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await _open(tester, 'open-background');
      expect(find.textContaining('«Приложений в режиме сна»'), findsOneWidget);
      expect(find.textContaining('Откроется системный запрос'), findsOneWidget);
      await tester.scrollUntilVisible(
        find.byKey(const Key('battery-open-settings')),
        200,
      );
      await tester.tap(find.byKey(const Key('battery-open-settings')));
      await tester.pumpAndSettle();
      expect(h.platform.systemScreens, ['battery-settings']);
      expect(
        find.textContaining('Экран батареи Samsung не открылся'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'battery state unknown and settings that do not open: text by the code',
    (tester) async {
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'en'},
      );
      h.platform
        ..battery = null
        ..settingsError = 'battery_settings_unavailable';
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await _open(tester, 'open-background');
      expect(
        find.text('Could not find out whether battery optimization is on.'),
        findsOneWidget,
      );
      await tester.scrollUntilVisible(
        find.byKey(const Key('battery-open-settings')),
        200,
      );
      await tester.tap(find.byKey(const Key('battery-open-settings')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Could not open the battery settings'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'leak protection: Android state, VPN settings button and what cannot be known',
    (tester) async {
      final h = await _settings(tester);
      await _open(tester, 'open-leak-protection');
      expect(find.text('Always-on VPN'), findsOneWidget);
      expect(find.text('Block connections without VPN'), findsOneWidget);
      expect(find.text('Off'), findsNWidgets(2));
      expect(
        find.text('Works only together with Always-on VPN.'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('leak-open-vpn-settings')));
      await tester.pumpAndSettle();
      expect(h.platform.systemScreens, ['vpn-settings']);
      await tester.scrollUntilVisible(
        find.text('What Android does not tell apps'),
        200,
      );
      expect(
        find.textContaining('whether another app is the always-on VPN'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'leak protection (ru): on, and unknown when the service does not answer',
    (tester) async {
      final h = await _settings(tester, lang: 'ru');
      h.bridge.leak = LeakProtection(alwaysOn: true, lockdown: true);
      await _open(tester, 'open-leak-protection');
      expect(find.text('Включено'), findsNWidgets(2));
      expect(
        find.text('Действует только вместе с «Постоянной VPN».'),
        findsNothing,
      );
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      h.bridge.leak = null;
      await _open(tester, 'open-leak-protection');
      expect(find.text('Неизвестно'), findsNWidgets(2));
      expect(
        find.text('Android не сообщил состояние: служба VPN не отвечает.'),
        findsOneWidget,
      );
    },
  );
}
