// Кабинет из приложения (docs/07, «Кабинет: TWA и Custom Tab»): одноразовая ссылка на origin кабинета — в Trusted Web
// Activity в цветах темы приложения; запасные пути — Custom Tab с причиной в журнале, браузера с Custom Tabs нет —
// url_launcher, ссылка не на origin кабинета — Custom Tab без TWA. Одноразовый код в журнал не попадает.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/platform/platform.dart';
import 'package:tayra_vpn/src/theme/tayra_theme.dart';
import 'package:tayra_vpn/src/widgets/common.dart';

import 'harness.dart';

String _journal(Harness h) =>
    h.services.log.entries.map((e) => e.message).join('\n');

/// «Настройки» → «Личный кабинет».
Future<Harness> _openCabinet(
  WidgetTester tester, {
  CabinetOpened? opens,
  FakePanel? panel,
  String theme = 'dark',
}) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': 'en', 'theme_mode': theme},
    panel: panel,
  );
  if (opens != null) h.platform.cabinetOpens = opens;
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-settings')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-cabinet')));
  await tester.pumpAndSettle();
  return h;
}

void main() {
  testWidgets('the cabinet opens as a Trusted Web Activity in the app colors', (
    tester,
  ) async {
    final h = await _openCabinet(tester);
    final (url, style) = h.platform.cabinetTabs.single;
    expect(url.toString(), startsWith('https://app.example.net/handoff#code='));
    expect(style.dark, isTrue);
    expect(style.toolbarColor, TayraColors.darkSurface0.toARGB32());
    expect(style.navigationBarColor, TayraColors.darkSurface0.toARGB32());
    expect(
      _journal(h),
      contains(
        'cabinet opened as a Trusted Web Activity in com.android.chrome',
      ),
    );
    expect(_journal(h), isNot(contains('Custom Tab')));
    expect(_journal(h), isNot(contains('hc1')));
  });

  testWidgets('the light theme gives a light tab', (tester) async {
    final h = await _openCabinet(tester, theme: 'light');
    final (_, style) = h.platform.cabinetTabs.single;
    expect(style.dark, isFalse);
    expect(style.toolbarColor, TayraColors.lightSurface0.toARGB32());
  });

  testWidgets(
    'an unverified relationship falls back to a Custom Tab with the reason',
    (tester) async {
      final h = await _openCabinet(
        tester,
        opens: CabinetOpened(
          mode: 'custom_tab',
          browser: 'com.android.chrome',
          reason:
              'the browser did not verify https://app.example.net for this app',
        ),
      );
      expect(h.platform.opened, hasLength(1));
      expect(
        _journal(h),
        contains(
          'cabinet opened as a Custom Tab in com.android.chrome: the browser did not verify https://app.example.net',
        ),
      );
    },
  );

  testWidgets(
    'no browser with Custom Tabs: url_launcher opens the link as before',
    (tester) async {
      final h = await _openCabinet(
        tester,
        opens: CabinetOpened(
          mode: 'none',
          reason: 'no browser supports Custom Tabs',
        ),
      );
      expect(h.platform.cabinetTabs, hasLength(1));
      expect(
        h.platform.opened.single.toString(),
        startsWith('https://app.example.net/handoff#code='),
      );
      expect(
        _journal(h),
        contains(
          'cabinet opened as a Custom Tab: no browser supports Custom Tabs',
        ),
      );
    },
  );

  testWidgets('a one-time link off the cabinet origin is not opened as a TWA', (
    tester,
  ) async {
    final panel = FakePanel()
      ..on(
        'POST /v1/me/handoff',
        200,
        '{"url": "https://other.example.net/handoff#code=hc2", "expires_at": "2026-10-24T10:01:00Z"}',
      );
    final h = await _openCabinet(tester, panel: panel);
    expect(h.platform.cabinetTabs, isEmpty);
    expect(h.platform.opened.single.host, 'other.example.net');
    expect(
      _journal(h),
      contains(
        'cabinet opened as a Custom Tab: the one-time link is on https://other.example.net, not on the cabinet origin https://app.example.net',
      ),
    );
    expect(_journal(h), isNot(contains('hc2')));
  });

  test('sameOrigin compares scheme, host and port', () {
    final cabinet = Uri.parse('https://app.example.net');
    expect(
      sameOrigin(Uri.parse('https://APP.example.net/x#c=1'), cabinet),
      isTrue,
    );
    expect(
      sameOrigin(Uri.parse('https://app.example.net:443/x'), cabinet),
      isTrue,
    );
    expect(
      sameOrigin(Uri.parse('https://app.example.net:8443/x'), cabinet),
      isFalse,
    );
    expect(sameOrigin(Uri.parse('http://app.example.net/x'), cabinet), isFalse);
    expect(
      sameOrigin(Uri.parse('https://pay.example.net/x'), cabinet),
      isFalse,
    );
  });
}
