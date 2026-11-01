// Обновление на экранах: плашка «Доступно обновление X» на главном, экран обновления, пункты настроек (канал,
// автоматическая проверка, «Проверить обновления») и пометка сборки без ключей списка.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/update/update_config.dart';
import 'package:tayra_vpn/src/update/update_controller.dart';

import 'harness.dart';

Future<Harness> _signedIn(
  WidgetTester tester, {
  String lang = 'en',
  bool keys = true,
  String list = 'valid.json',
  String pubkeys = testReleaseKey,
  int apkStatus = 200,
}) async {
  final dir = Directory.systemTemp.createTempSync('tayra-update-ui-').path;
  addTearDown(() => Directory(dir).deleteSync(recursive: true));
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': lang},
    updates: (settings, log) => UpdateController(
      config: UpdateConfig.parse(
        pubkeys: keys ? pubkeys : '',
        mirror: '',
        log: log,
      ),
      client: MockClient((req) async {
        final apk = RegExp(r'^/android/tayra-1\.2\.0-5-([a-z0-9_-]+)\.apk$')
            .firstMatch(req.url.path);
        if (req.url.path == '/android/versions.json') {
          return http.Response.bytes(releaseFixture(list), 200);
        }
        if (apk != null && apkStatus != 200) {
          return http.Response('unavailable', apkStatus);
        }
        if (apk != null) {
          return http.Response.bytes(
            releaseFixture('s-${apk.group(1)}.bin'),
            200,
          );
        }
        return http.Response('not found', 404);
      }),
      timeout: const Duration(seconds: 5),
      userAgent: 'TayraAndroid/0.1.0 (1)',
      store: MemoryUpdateStore(),
      platform: FakeUpdatePlatform(dir)..versionName = '1.2.0',
      settings: settings,
      log: log,
      installedBuild: 1,
      vpnOn: () => false,
      now: () => DateTime.utc(2026, 11, 1),
    ),
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  return h;
}

void main() {
  testWidgets(
    'update available: banner on home, the update screen with version, build, date and Download',
    (tester) async {
      final h = await _signedIn(tester);
      expect(find.byKey(const Key('update-available')), findsNothing);
      await tester.runAsync(h.services.updates.check);
      await tester.pumpAndSettle();
      expect(find.text('Update 1.2.0 is available'), findsOneWidget);
      await tester.tap(find.text('Update'));
      await tester.pumpAndSettle();
      expect(find.text('App update'), findsOneWidget);
      expect(
        find.text('Version 1.2.0 (build 5), released Oct 25, 2026'),
        findsOneWidget,
      );
      expect(find.text('Size: 0.0 MB'), findsOneWidget);
      expect(find.byKey(const Key('update-download')), findsOneWidget);
      expect(find.byKey(const Key('update-check')), findsOneWidget);
    },
  );

  testWidgets(
    'the APK does not download from any source: the update screen offers the Telegram bot, tg:// then https://t.me',
    (tester) async {
      final h = await _signedIn(tester, apkStatus: 404);
      await tester.runAsync(h.services.updates.check);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Update'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update-bot')), findsNothing);
      await tester.runAsync(h.services.updates.download);
      await tester.pumpAndSettle();
      expect(
        h.services.updates.deliveryFailed,
        isTrue,
        reason: '${h.services.updates.error}',
      );
      expect(find.text('Does not download?'), findsOneWidget);
      // Приложения Telegram нет: tg:// не открылся — https://t.me с тем же start (ABI файла обновления).
      h.platform.noAppFor.add('tg');
      await tester.ensureVisible(find.byKey(const Key('update-bot')));
      await tester.tap(find.byKey(const Key('update-bot')));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await tester.pumpAndSettle();
      expect(h.platform.external, [
        Uri.parse('https://t.me/tayravpnbot?start=apk_arm64-v8a'),
      ]);
      final log = h.services.log.entries.map((e) => e.message).join('\n');
      expect(
        log,
        contains('the update screen offers the APK in the Telegram bot'),
      );
      expect(
        log,
        contains(
          'tg:// for @tayravpnbot did not open (browser_unavailable): trying https://t.me',
        ),
      );
      // Telegram есть — сразу tg://resolve.
      h.platform.noAppFor.clear();
      await tester.tap(find.byKey(const Key('update-bot')));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await tester.pumpAndSettle();
      expect(
        h.platform.external.last,
        Uri.parse('tg://resolve?domain=tayravpnbot&start=apk_arm64-v8a'),
      );
    },
  );

  testWidgets('Russian texts: the banner and Download', (tester) async {
    final h = await _signedIn(tester, lang: 'ru');
    await tester.runAsync(h.services.updates.check);
    await tester.pumpAndSettle();
    expect(find.text('Доступно обновление 1.2.0'), findsOneWidget);
    await tester.tap(find.text('Обновить'));
    await tester.pumpAndSettle();
    expect(find.text('Скачать'), findsOneWidget);
  });

  testWidgets(
    'a rejected list: the text with the code on the update screen, no banner',
    (tester) async {
      final h = await _signedIn(tester, lang: 'ru', list: 'tampered.json');
      await tester.runAsync(h.services.updates.check);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update-available')), findsNothing);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('check-updates')),
        200,
      );
      // Пункт целиком на экране: «Подключать VPN после обновления» сдвинул его к краю.
      await tester.ensureVisible(find.byKey(const Key('check-updates')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('check-updates')));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Не удалось проверить обновления: список версий не подписан Tayra, поэтому ничего не будет установлено. '
          'Попробуйте позже; если повторится — напишите в поддержку. (update_list_signature_invalid)',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'settings: channel and automatic checks; Check for updates opens the screen and checks',
    (tester) async {
      final h = await _signedIn(tester);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('update_channel-beta')),
        200,
      );
      expect(find.text('Update channel'), findsOneWidget);
      // Пункт может остаться у самого края экрана (выше — новые настройки): довести до видимой области.
      await tester.ensureVisible(find.byKey(const Key('update_channel-beta')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('update_channel-beta')));
      await tester.pumpAndSettle();
      expect(h.services.settings.value('update_channel'), 'beta');
      await tester.scrollUntilVisible(
        find.byKey(const Key('check-updates')),
        200,
      );
      await tester.tap(find.byKey(const Key('update_auto_check')));
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('update_auto_check'), isFalse);
      await tester.tap(find.byKey(const Key('check-updates')));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      await tester.pumpAndSettle();
      // Канал beta: выпуск 1.3.0.
      expect(find.text('Update 1.3.0 is available'), findsOneWidget);
    },
  );

  testWidgets(
    'a build without list keys: “Updates are not configured in this build”',
    (tester) async {
      await _signedIn(tester, keys: false);
      await tester.tap(find.byKey(const Key('open-settings')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('check-updates')),
        200,
      );
      expect(
        find.text('Updates are not configured in this build'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('update_channel-beta')), findsNothing);
    },
  );

  testWidgets(
    'the banner: readable in both themes, the whole card and the Update button open the update screen',
    (tester) async {
      for (final theme in ['light', 'dark']) {
        final h = await _signedIn(tester);
        await h.services.settings.set('theme_mode', theme);
        await tester.runAsync(h.services.updates.check);
        await tester.pumpAndSettle();
        final card = tester.widget<Card>(
          find.byKey(const Key('update-available')),
        );
        final title = tester.widget<Text>(
          find.text('Update 1.2.0 is available'),
        );
        final ratio = contrastRatio(title.style!.color!, card.color!);
        expect(ratio, greaterThanOrEqualTo(4.5), reason: '$theme: $ratio');
        expect(
          find.byKey(const Key('update-available-action')),
          findsOneWidget,
        );
        // Нажатие на заголовок (не на кнопку) — тоже экран обновления.
        await tester.tap(find.text('Update 1.2.0 is available'));
        await tester.pumpAndSettle();
        expect(find.text('App update'), findsOneWidget);
        await tester.pageBack();
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('update-available-action')));
        await tester.pumpAndSettle();
        expect(find.text('App update'), findsOneWidget);
        await tester.pumpWidget(const SizedBox());
      }
    },
  );

  testWidgets(
    'release notes: two lines on the banner, in full under What\'s new on the update screen',
    (tester) async {
      final h = await _signedIn(
        tester,
        lang: 'ru',
        list: 'notes.json',
        pubkeys: testNotesKey,
      );
      await tester.runAsync(h.services.updates.check);
      await tester.pumpAndSettle();
      final short = tester.widget<Text>(
        find.byKey(const Key('update-available-notes')),
      );
      expect(short.maxLines, 2);
      expect(short.data, startsWith('Плашка обновления стала заметнее'));
      await tester.tap(find.byKey(const Key('update-available-action')));
      await tester.pumpAndSettle();
      expect(find.text('Что нового'), findsOneWidget);
      expect(
        find.text(
          'Плашка обновления стала заметнее и нажимается целиком.\nПосле обновления VPN подключается снова.',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets('no notes: only the version on the banner and the screen', (
    tester,
  ) async {
    final h = await _signedIn(tester);
    await tester.runAsync(h.services.updates.check);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('update-available-notes')), findsNothing);
    await tester.tap(find.byKey(const Key('update-available-action')));
    await tester.pumpAndSettle();
    expect(find.text("What's new"), findsNothing);
  });

  testWidgets(
    'downloaded and checked: the Play Protect note before Install, in Russian',
    (tester) async {
      final h = await _signedIn(tester, lang: 'ru');
      await tester.runAsync(h.services.updates.check);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('update-available-action')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update-play-protect')), findsNothing);
      await tester.runAsync(h.services.updates.download);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('update-install')), findsOneWidget);
      final note = tester.widget<Text>(
        find.byKey(const Key('update-play-protect')),
      );
      expect(note.data, contains('«Установить без проверки»'));
      expect(note.data, contains('Google Play Защиты'));
    },
  );

  testWidgets('settings: Reconnect the VPN after an update can be turned off', (
    tester,
  ) async {
    final h = await _signedIn(tester);
    await tester.tap(find.byKey(const Key('open-settings')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('update_reconnect_vpn')),
      200,
    );
    expect(find.text('Reconnect the VPN after an update'), findsOneWidget);
    expect(h.services.settings.toggle('update_reconnect_vpn'), isTrue);
    // Переключатель целиком на экране (над ним — выбор срока журнала): касание — по нему, а не по краю списка.
    await tester.ensureVisible(find.byKey(const Key('update_reconnect_vpn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('update_reconnect_vpn')));
    await tester.pumpAndSettle();
    expect(h.services.settings.toggle('update_reconnect_vpn'), isFalse);
  });
}
