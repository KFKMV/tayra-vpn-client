// «Лицензия» и «Исходный код» в настройках (GPL-3.0; settings_screen.dart, license_screen.dart, lib/src/licenses.dart;
// docs/04, «Лицензии в приложении», «Исходники выпусков»): экран GPL-3.0 с текстом лицензии, лицензии компонентов —
// ссылкой на нём (записи Go-компонентов из assets/licenses/ по версиям core/go.mod), ссылка на исходники этой версии в
// публичном репозитории во внешнем браузере.
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/licenses.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/version.dart';

import 'harness.dart';

Future<Harness> _settings(WidgetTester tester, String lang, String key) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': lang},
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-settings')));
  await tester.pumpAndSettle();
  await tester.scrollUntilVisible(find.byKey(Key(key)), 200);
  await tester.ensureVisible(find.byKey(Key(key)));
  await tester.pumpAndSettle();
  return h;
}

/// Открывает экран «Лицензия» и ждёт текст GPL: он читается из ресурсов настоящим вводом-выводом, вне тестового
/// времени.
Future<void> _openLicense(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('settings-licenses')));
  await tester.pump();
  for (
    var i = 0;
    i < 100 && find.byKey(const Key('license-text')).evaluate().isEmpty;
    i++
  ) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
  }
  await tester.pumpAndSettle();
  expect(find.byKey(const Key('license-text')), findsOneWidget);
}

/// Версия модуля [path] из core/go.mod (require).
String _goModVersion(String path) {
  final m = RegExp(
    '^\\s*${RegExp.escape(path)} (v\\S+)',
    multiLine: true,
  ).firstMatch(File('../core/go.mod').readAsStringSync());
  expect(m, isNotNull, reason: '$path is not in core/go.mod');
  return m!.group(1)!;
}

/// Ресурсы приложения без файла [missing] (проверка, что потеря текста видна в журнале) — свой кэш, не общий с
/// rootBundle: строки, прочитанные в обычном тесте, не достаются тестам виджетов со страницей лицензий.
class _TestAssets extends CachingAssetBundle {
  _TestAssets([this.missing]);

  final String? missing;

  @override
  Future<ByteData> load(String key) {
    if (key == missing) throw FlutterError('asset $key is missing');
    return rootBundle.load(key);
  }
}

void main() {
  test('source code: v<version> for Android, win-v<version> for Windows', () {
    expect(
      sourceCodeUrl('0.9.3').toString(),
      'https://github.com/KFKMV/tayra-vpn-client/tree/v0.9.3',
    );
    expect(
      sourceCodeUrl('0.9.3', windows: true).toString(),
      'https://github.com/KFKMV/tayra-vpn-client/tree/win-v0.9.3',
    );
  });

  test(
    'source code address: the tag of this version in the public repository',
    () {
      expect(
        sourceCodeUrl(appVersionName).toString(),
        'https://github.com/KFKMV/tayra-vpn-client/tree/v$appVersionName',
      );
    },
  );

  test('component licenses: the app, sing-box, Xray and amneziawg-go at go.mod versions, Go itself', () async {
    final log = AppLog();
    final entries = await componentLicenses(_TestAssets(), log).toList();
    final byPackage = {
      for (final e in entries)
        for (final p in e.packages)
          p: e.paragraphs.map((p) => p.text).join('\n'),
    };
    expect(byPackage['Tayra VPN'], contains('GNU GENERAL PUBLIC LICENSE'));
    expect(byPackage['Tayra VPN'], contains('Version 3, 29 June 2007'));
    for (final (module, mark) in [
      ('github.com/sagernet/sing-box', 'GNU General Public License'),
      ('github.com/xtls/xray-core', 'Mozilla Public License Version 2.0'),
      (
        'github.com/amnezia-vpn/amneziawg-go/v3',
        'Permission is hereby granted',
      ),
    ]) {
      final name = '$module ${_goModVersion(module)}';
      expect(byPackage.keys, contains(name));
      expect(byPackage[name], contains(mark), reason: name);
    }
    expect(byPackage.keys.where((p) => p.startsWith('Go go1.')), hasLength(1));
    expect(byPackage.keys, contains('androidx.browser:browser:1.9.0'));
    expect(log.entries.where((e) => e.level == LogLevel.error), isEmpty);
  });

  test('component licenses: an unreadable text is a log error, the rest is shown', () async {
    final log = AppLog();
    final entries = await componentLicenses(
      _TestAssets('assets/licenses/GPL-3.0.txt'),
      log,
    ).toList();
    expect(entries.expand((e) => e.packages), isNot(contains('Tayra VPN')));
    expect(
      entries.expand((e) => e.packages),
      contains(startsWith('github.com/sagernet/sing-box ')),
    );
    expect(
      log.entries.map((e) => e.message),
      contains(
        startsWith(
          'licenses: assets/licenses/GPL-3.0.txt of Tayra VPN is not readable',
        ),
      ),
    );
  });

  test(
    'component licenses: no index is a log error, not an empty page in silence',
    () async {
      final log = AppLog();
      final entries = await componentLicenses(
        _TestAssets(licensesIndexAsset),
        log,
      ).toList();
      expect(entries, isEmpty);
      expect(
        log.entries.map((e) => e.message),
        contains(startsWith('licenses: $licensesIndexAsset is not readable')),
      );
    },
  );

  for (final lang in ['en', 'ru']) {
    testWidgets(
      'license ($lang): GPL-3.0 with its text, component licenses behind one link',
      (tester) async {
        await _settings(tester, lang, 'settings-licenses');
        final l = lookupAppLocalizations(Locale(lang));
        expect(find.text(l.settingsLicenses), findsOneWidget);
        expect(find.text(l.settingsLicensesDescription), findsOneWidget);
        expect(l.settingsLicensesDescription, contains('GPL-3.0'));
        await _openLicense(tester);
        expect(find.text(l.settingsLicensesLegalese), findsOneWidget);
        final text = tester.widget<SelectableText>(
          find.byKey(const Key('license-text')),
        );
        expect(text.data, contains('GNU GENERAL PUBLIC LICENSE'));
        expect(find.text(l.settingsComponentLicenses), findsOneWidget);
        await tester.tap(find.byKey(const Key('component-licenses')));
        await tester.pumpAndSettle();
        expect(find.byType(LicensePage), findsOneWidget);
        expect(
          find.text(l.settingsVersion(appVersionName, appVersionCode)),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'source code ($lang): this version under GPL-3.0, opened in the external browser',
      (tester) async {
        final h = await _settings(tester, lang, 'settings-source-code');
        final l = lookupAppLocalizations(Locale(lang));
        expect(find.text(l.settingsSourceCode), findsOneWidget);
        expect(
          find.text(l.settingsSourceCodeDescription(appVersionName)),
          findsOneWidget,
        );
        expect(
          l.settingsSourceCodeDescription(appVersionName),
          contains('GPL-3.0'),
        );
        await tester.tap(find.byKey(const Key('settings-source-code')));
        await tester.pumpAndSettle();
        expect(h.platform.external, [sourceCodeUrl(appVersionName)]);
        expect(h.platform.opened, isEmpty);
      },
    );
  }

  testWidgets('licenses: registered component entries are listed on the page', (
    tester,
  ) async {
    final h = await _settings(tester, 'en', 'settings-licenses');
    registerComponentLicenses(h.services.log);
    await _openLicense(tester);
    await tester.tap(find.byKey(const Key('component-licenses')));
    // Страница собирает лицензии вне тестового времени (ресурсы, разбор в изоляте): ждём, пока уйдёт индикатор.
    await tester.pump();
    for (
      var i = 0;
      i < 50 && find.byType(CircularProgressIndicator).evaluate().isNotEmpty;
      i++
    ) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 200)),
      );
      await tester.pump();
    }
    await tester.pumpAndSettle();
    final singBox =
        'github.com/sagernet/sing-box ${_goModVersion('github.com/sagernet/sing-box')}';
    await tester.scrollUntilVisible(
      find.text(singBox),
      300,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text(singBox), findsOneWidget);
    expect(
      h.services.log.entries.where((e) => e.level == LogLevel.error),
      isEmpty,
    );
  });

  testWidgets(
    'source code: no app to open the link — a clear error, not silence',
    (tester) async {
      final h = await _settings(tester, 'en', 'settings-source-code');
      h.platform.noAppFor.add('https');
      await tester.tap(find.byKey(const Key('settings-source-code')));
      await tester.pumpAndSettle();
      final l = lookupAppLocalizations(const Locale('en'));
      expect(find.textContaining(l.errorBrowserUnavailable), findsOneWidget);
      expect(h.platform.external, isEmpty);
    },
  );
}
