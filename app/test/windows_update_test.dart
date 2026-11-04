// Обновление на Windows (W4): проверку, загрузку, сверку и запуск установщика делает служба (update.*), интерфейс —
// канал из настройки и экраны: плашка, экран обновления с «Установить», пояснения (как идёт установка, бета без
// подписи), прогресс, «Установка», отказы службы с кодом; уведомление «Новая версия».
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/screens/update_screen.dart';
import 'package:tayra_vpn/src/update/update_controller.dart';
import 'package:tayra_vpn/src/update/service_updates.dart';

import 'harness.dart';
import 'windows_fake_service.dart';

Map<String, Object?> _release({String auth = 'unsigned'}) => {
  'version': '0.9.3',
  'version_code': 34,
  'published': '2026-11-03',
  'size_bytes': 41943040,
  'sha256': 'ab' * 32,
  'authenticode': auth,
  'notes': {'en': 'First Windows beta.\nSecond line.', 'ru': 'Первая бета.'},
};

final _panel = FakePanel();

FakeWindowsService _service() => FakeWindowsService(_panel.client());

Future<WindowsHarness> _start(
  WidgetTester tester,
  FakeWindowsService svc, {
  Map<String, String> settings = const {'language': 'en'},
}) async {
  final p = _panel;
  final h = await windowsHarness(
    panel: p,
    service: svc,
    token: 't',
    device: deviceRecord(),
    settings: settings,
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  return h;
}

void main() {
  testWidgets(
    'windows: the service finds an update, the screen offers Install, the service downloads and starts the installer',
    (tester) async {
      final svc = _service()..updateRelease = _release();
      final h = await _start(
        tester,
        svc,
        settings: {'language': 'en', 'update_channel': 'beta'},
      );
      final u = h.services.updates;
      expect(u.enabled, isTrue);
      await tester.runAsync(u.check);
      await tester.pumpAndSettle();
      expect(svc.updateChannel, 'beta');
      expect(u.phase, UpdatePhase.available);
      expect(find.text('Update 0.9.3 is available'), findsOneWidget);
      await tester.tap(find.byKey(const Key('update-available-action')));
      await tester.pumpAndSettle();
      expect(
        find.text('Version 0.9.3 (build 34), released Nov 3, 2026'),
        findsOneWidget,
      );
      expect(find.text('Size: 40.0 MB'), findsOneWidget);
      expect(find.text('First Windows beta.\nSecond line.'), findsOneWidget);
      expect(find.byKey(const Key('update-windows-note')), findsOneWidget);
      expect(find.byKey(const Key('update-windows-unsigned')), findsOneWidget);
      // «Скачать» Android на Windows — «Установить»: служба скачивает, сверяет и запускает установщик одним действием.
      expect(
        find.descendant(
          of: find.byKey(const Key('update-download')),
          matching: find.text('Install'),
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('update-download')));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      await tester.pumpAndSettle();
      expect(u.phase, UpdatePhase.installing);
      expect(svc.installerStarted, 34);
      expect(find.byKey(const Key('update-installing')), findsOneWidget);
      expect(
        find.textContaining('The Tayra window will close'),
        findsOneWidget,
      );
      expect(
        h.services.log.entries.map((e) => e.message).join('\n'),
        contains('is started by the service'),
      );
    },
  );

  testWidgets('windows: up to date; a signed release has no unsigned warning', (
    tester,
  ) async {
    final svc = _service();
    final h = await _start(tester, svc);
    final u = h.services.updates;
    await tester.runAsync(u.check);
    await tester.pumpAndSettle();
    expect(u.phase, UpdatePhase.upToDate);
    expect(svc.updateChannel, 'stable');
    expect(u.checkedAt, isNotNull);
    svc.updateRelease = _release(auth: 'signed');
    await tester.runAsync(u.check);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('update-available-action')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('update-windows-note')), findsOneWidget);
    expect(find.byKey(const Key('update-windows-unsigned')), findsNothing);
  });

  testWidgets('windows: a refusal of the service is shown with its code', (
    tester,
  ) async {
    final svc = _service()..updateFails = 'update_off';
    final h = await _start(tester, svc);
    await tester.runAsync(h.services.updates.check);
    await tester.pumpAndSettle();
    final e = h.services.updates.error;
    expect(e?.code, 'update_off');
    expect(
      updateErrorText(lookupAppLocalizations(const Locale('ru')), e!),
      'Эта сборка Tayra не проверяет обновления сама. Скачайте новую версию с сайта Tayra. (update_off)',
    );
  });

  testWidgets(
    'windows: updates off in the service build — no check, «not configured» on the screen',
    (tester) async {
      final svc = _service()..updatePhase = 'off';
      final h = await _start(tester, svc);
      final u = h.services.updates;
      // Автоматическая проверка выключена: start только читает состояние службы (таймер — снят dispose ниже).
      await h.services.settings.set('update_auto_check', 'false');
      await tester.runAsync(u.start);
      await tester.runAsync(u.check);
      expect(u.phase, UpdatePhase.off);
      expect(svc.calls.where((c) => c.$2 == 'update.check'), isEmpty);
      await tester.pumpWidget(
        MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: UpdateScreen(services: h.services),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update-off')), findsOneWidget);
      u.dispose();
    },
  );

  test('windows: the update state of the service is parsed strictly', () {
    final st = parseServiceUpdateState({
      'phase': 'downloading',
      'channel': 'beta',
      'installed_code': 33,
      'release': _release(),
      'received': 100,
      'from_mirror': true,
      'error': {'code': 'update_download_failed', 'message': 'no data'},
      'checked_at_ms': 1762171200000,
      'authenticode': 'if_signed',
    });
    expect(st.release?.versionCode, 34);
    expect(st.fromMirror, isTrue);
    expect(st.error?.code, 'update_download_failed');
    expect(st.checkedAt, isNotNull);
    for (final bad in <Object?>[
      null,
      {'phase': 'exploding'},
      {
        ...{'phase': 'idle', 'channel': '', 'installed_code': 'x'},
      },
    ]) {
      expect(() => parseServiceUpdateState(bad), throwsFormatException);
    }
  });
}
