// Раздел «О приложении» (settings_screen.dart, vpn/engines_text.dart; docs/07, «О приложении»): VPN-движки и их версии
// от службы — как в строке журнала `vpn service created: ... engines=[...]`; служба не ответила — «неизвестно» и
// строка в журнале; ядро не загрузилось — свой текст.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/vpn/engines_text.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

Future<Harness> _about(
  WidgetTester tester,
  String lang,
  void Function(Harness) setUp,
) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': lang},
  );
  setUp(h);
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-settings')));
  await tester.pumpAndSettle();
  await tester.scrollUntilVisible(find.byKey(const Key('settings-about')), 200);
  return h;
}

String _subtitle(WidgetTester tester) {
  final tile = tester.widget<ListTile>(find.byKey(const Key('settings-about')));
  return (tile.subtitle! as Text).data!;
}

void main() {
  test('engines: names as the projects write them, versions without v, not built marked', () {
    final l = lookupAppLocalizations(const Locale('ru'));
    expect(
      enginesText(l, [
        VpnEngine(name: 'sing-box', version: 'v1.14.3', built: true),
        VpnEngine(name: 'xray', version: 'v1.260327.0', built: true),
        VpnEngine(name: 'amneziawg', version: 'v3.1.20260828', built: false),
        VpnEngine(name: 'future', version: '2.0', built: true),
      ]),
      'VPN-движки: sing-box 1.14.3, Xray 1.260327.0, AmneziaWG 3.1.20260828 — не встроен, future 2.0.',
    );
    expect(enginesText(l, const []), l.settingsEnginesCoreFailed);
  });

  for (final lang in ['en', 'ru']) {
    testWidgets(
      'about ($lang): engine versions from the service, not the old test build text',
      (tester) async {
        await _about(tester, lang, (_) {});
        final l = lookupAppLocalizations(Locale(lang));
        final text = _subtitle(tester);
        expect(
          text,
          contains(
            l.settingsEngines(
              'sing-box 1.14.3, Xray 1.260327.0, AmneziaWG 3.1.20260828',
            ),
          ),
        );
        expect(
          text,
          isNot(contains(lang == 'ru' ? 'тестовую сборку' : 'test build')),
        );
      },
    );
  }

  testWidgets('about: the service does not answer — unknown, with a log line', (
    tester,
  ) async {
    final h = await _about(tester, 'ru', (h) => h.bridge.engineList = null);
    final l = lookupAppLocalizations(const Locale('ru'));
    expect(_subtitle(tester), contains(l.settingsEnginesUnknown));
    expect(
      h.services.log.entries.map((e) => e.message),
      contains(
        'settings: vpn engines are not known (vpn_service_unavailable): shown as unknown',
      ),
    );
  });

  testWidgets('about: the core did not load — its own text', (tester) async {
    await _about(tester, 'en', (h) {
      h.bridge.engineList = null;
      h.bridge.enginesError = 'core_unavailable';
    });
    final l = lookupAppLocalizations(const Locale('en'));
    expect(_subtitle(tester), contains(l.settingsEnginesCoreFailed));
  });
}
