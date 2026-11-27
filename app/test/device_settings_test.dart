// Экран «Настройки устройства»: вид перечислений и списков, выбор приложений, режим вместе со списком одним PATCH,
// названия настроек в ошибках, пояснение перед разрешением VPN.
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/app.dart';
import 'package:tayra_vpn/src/errors/error_text.dart';
import 'package:tayra_vpn/src/screens/device_settings_screen.dart';
import 'package:tayra_vpn/src/screens/vpn_permission_intro.dart';

import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

/// Панель с настройками устройства 11 [settings] (поверх образца): PATCH возвращает их с изменениями из тела;
/// [switchedOff] — что панель выключает сама (и сообщает), [removed] — что ушло из другого списка.
FakePanel panelWith([
  Map<String, Object?> settings = const {},
  List<String> switchedOff = const [],
  Map<String, List<String>> removed = const {},
]) {
  final devices = jsonDecode(fixture('devices')) as Map<String, Object?>;
  final list = (devices['devices']! as List).cast<Map<String, Object?>>();
  final app = list.firstWhere((d) => d['id'] == 11);
  final current = {...app['settings']! as Map<String, Object?>, ...settings};
  app['settings'] = current;
  final p = FakePanel()..on('GET /v1/devices', 200, jsonEncode(devices));
  p.routes['PATCH /v1/devices/11/settings'] = (req) {
    current.addAll(jsonDecode(req.body) as Map<String, Object?>);
    for (final k in switchedOff) {
      current[k] = false;
    }
    return reply(
      200,
      jsonEncode({
        'settings': current,
        'switched_off': switchedOff,
        'removed': removed,
        'config_update_required': false,
      }),
    );
  };
  return p;
}

Future<Harness> openDeviceSettings(WidgetTester tester, FakePanel p) async {
  final h = await harness(
    token: 't',
    device: deviceRecord(),
    settings: {'language': 'en'},
    panel: p,
  );
  await tester.pumpWidget(TayraApp(services: h.services));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-settings')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('open-device-settings')));
  await tester.pumpAndSettle();
  return h;
}

/// Прокрутить к [f] так, чтобы он был виден целиком: scrollUntilVisible останавливается, едва край показался, и нажатие
/// в центр плитки у нижнего края мимо неё (длинные описания разделов).
Future<void> scrollTo(WidgetTester tester, Finder f) async {
  await tester.scrollUntilVisible(
    f,
    200,
    scrollable: find.byType(Scrollable).first,
  );
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'block notice: local, on by default next to the app settings, sent to the service at once without a PATCH',
    (tester) async {
      final p = panelWith();
      final h = await openDeviceSettings(tester, p);
      h.services.vpn.syncServiceSettings(h.services.settings);
      await tester.pumpAndSettle();
      // Значение по умолчанию записано при первом запуске и передано службе.
      expect(h.services.settings.value('vpn_block_notice'), 'true');
      expect(h.bridge.serviceSettings.last.blockNotice, isTrue);
      final tile = find.byKey(const Key('vpn_block_notice'));
      await scrollTo(tester, tile);
      expect(find.text('Internet blocking notification'), findsOneWidget);
      expect(
        find.textContaining('Android shows an ongoing notification'),
        findsOneWidget,
      );
      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(h.services.settings.toggle('vpn_block_notice'), isFalse);
      expect(h.bridge.serviceSettings.last.blockNotice, isFalse);
      expect(
        tester
            .widget<SwitchListTile>(find.byKey(const Key('vpn_block_notice')))
            .value,
        isFalse,
      );
      expect(p.requests('PATCH /v1/devices/11/settings'), isEmpty);
    },
  );

  testWidgets(
    'sections “Sites and addresses” and “Apps”: checkboxes, lists under every mode, switched on or off',
    (tester) async {
      await openDeviceSettings(
        tester,
        panelWith({
          'direct_routes_on': true,
          'direct_routes': ['bank.example.kz', '192.0.2.0/24'],
          'vpn_routes': ['telegram.org'],
        }),
      );
      expect(find.byKey(const Key('section-sites')), findsOneWidget);
      expect(find.text('Sites and addresses'), findsOneWidget);
      final vpnOn = find.byKey(const Key('setting-vpn_routes_on'));
      expect(tester.widget<CheckboxListTile>(vpnOn).value, isFalse);
      // Список выключенного режима хранится и виден под галочкой: его можно посмотреть и подготовить заранее.
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-vpn_routes')),
          matching: find.text('1 entry'),
        ),
        findsOneWidget,
      );
      expect(
        tester
            .widget<CheckboxListTile>(
              find.byKey(const Key('setting-direct_routes_on')),
            )
            .value,
        isTrue,
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-direct_routes')),
          matching: find.text('2 entries'),
        ),
        findsOneWidget,
      );
      await scrollTo(tester, find.byKey(const Key('section-apps')));
      expect(find.byKey(const Key('setting-vpn_apps_on')), findsOneWidget);
      expect(find.byKey(const Key('setting-vpn_apps')), findsOneWidget);
      // Остальные настройки панели — в «Других настройках».
      await scrollTo(tester, find.byKey(const Key('section-more')));
      await scrollTo(tester, find.byKey(const Key('setting-protocol')));
      expect(find.byKey(const Key('setting-protocol')), findsOneWidget);
    },
  );

  testWidgets(
    'the list of a switched-off mode is edited in advance: only the list is saved, the mode stays off',
    (tester) async {
      final p = panelWith({
        'direct_routes_on': false,
        'direct_routes': <String>[],
      });
      final h = await openDeviceSettings(tester, p);
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-direct_routes')),
          matching: find.text('0 entries'),
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('setting-direct_routes')));
      await tester.pumpAndSettle();
      // Режим выключен — подсказки «если список будет пустым, … выключится» нет: выключать нечего.
      expect(
        find.text('An empty list will turn off “Sites outside VPN”.'),
        findsNothing,
      );
      await tester.enterText(
        find.byKey(const Key('list-input')),
        'bank.example.kz',
      );
      await tester.tap(find.byKey(const Key('list-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'direct_routes': ['bank.example.kz'],
      });
      expect(
        h.services.account.deviceInfo!.settings['direct_routes_on'],
        isFalse,
      );
      expect(
        tester
            .widget<CheckboxListTile>(
              find.byKey(const Key('setting-direct_routes_on')),
            )
            .value,
        isFalse,
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-direct_routes')),
          matching: find.text('1 entry'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    '“Only selected apps through VPN” with an empty list opens the app picker and saves both in one PATCH',
    (tester) async {
      final p = panelWith();
      final h = await openDeviceSettings(tester, p);
      await scrollTo(tester, find.byKey(const Key('setting-vpn_apps_on')));
      await tester.tap(find.byKey(const Key('setting-vpn_apps_on')));
      await tester.pumpAndSettle();
      // Выбор приложений: обычные со значком; системные и без значка — по «Показать системные».
      expect(find.text('Telegram'), findsOneWidget);
      expect(find.text('Chrome'), findsOneWidget);
      expect(find.text('Settings'), findsNothing);
      // Режим ещё не включён — подсказки «выключится» нет; «Сохранить» доступно и с пустым выбором.
      expect(find.byKey(const Key('apps-empty-switches-off')), findsNothing);
      final save = find.byKey(const Key('apps-save'));
      expect(tester.widget<TextButton>(save).onPressed, isNotNull);
      await tester.tap(find.byKey(const Key('apps-show-system')));
      await tester.pumpAndSettle();
      expect(find.text('Settings'), findsOneWidget);
      await tester.enterText(find.byKey(const Key('apps-search')), 'tele');
      await tester.pumpAndSettle();
      expect(find.text('Chrome'), findsNothing);
      await tester.tap(find.byKey(const Key('app-org.telegram.messenger')));
      await tester.pumpAndSettle();
      expect(find.text('1 app selected'), findsOneWidget);
      expect(p.requests('PATCH /v1/devices/11/settings'), isEmpty);
      await tester.tap(save);
      await tester.pumpAndSettle();
      expect(p.requests('PATCH /v1/devices/11/settings'), hasLength(1));
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'vpn_apps_on': true,
        'vpn_apps': ['org.telegram.messenger'],
      });
      expect(h.services.account.deviceInfo!.settings['vpn_apps_on'], isTrue);
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-vpn_apps')),
          matching: find.text('1 entry'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    '“Hide VPN from apps”: a separate item in “Apps”, shown with both app modes off; any app; “Save changes?” on back',
    (tester) async {
      final p = panelWith({
        'hidden_apps': ['com.android.chrome'],
      });
      await openDeviceSettings(tester, p);
      final item = find.byKey(const Key('setting-hidden_apps'));
      await scrollTo(tester, item);
      expect(find.text('Hide VPN from apps'), findsOneWidget);
      expect(
        find.descendant(of: item, matching: find.text('1 app')),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: item,
          matching: find.textContaining('the system excludes the app'),
        ),
        findsOneWidget,
      );
      // Описание раздела больше не отсылает к выбору приложений.
      expect(find.textContaining('in the app selection'), findsNothing);
      await tester.tap(item);
      await tester.pumpAndSettle();
      // Тот же выбор приложений: все приложения, «Показать системные», без ограничения.
      expect(find.byKey(const Key('apps-show-system')), findsOneWidget);
      expect(find.byKey(const Key('apps-choices-hint')), findsNothing);
      expect(find.text('Telegram'), findsOneWidget);
      expect(
        tester
            .widget<CheckboxListTile>(
              find.byKey(const Key('app-com.android.chrome')),
            )
            .value,
        isTrue,
      );
      await tester.tap(find.byKey(const Key('app-org.telegram.messenger')));
      await tester.pumpAndSettle();
      // «Назад» с несохранённым — общий вопрос «Сохранить изменения?»; «Сохранить» — один PATCH только этого списка.
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('unsaved-dialog')), findsOneWidget);
      expect(p.requests('PATCH /v1/devices/11/settings'), isEmpty);
      await tester.tap(find.byKey(const Key('unsaved-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'hidden_apps': ['com.android.chrome', 'org.telegram.messenger'],
      });
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-hidden_apps')),
          matching: find.text('2 apps'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    '“Hide VPN from apps” with “Selected apps outside VPN”: only the apps of “Apps outside VPN”, with a hint',
    (tester) async {
      final p = panelWith({
        'direct_apps_on': true,
        'direct_apps': ['org.telegram.messenger'],
      });
      await openDeviceSettings(tester, p);
      final item = find.byKey(const Key('setting-hidden_apps'));
      await scrollTo(tester, item);
      expect(
        find.descendant(of: item, matching: find.text('0 apps')),
        findsOneWidget,
      );
      await tester.tap(item);
      await tester.pumpAndSettle();
      expect(
        find.text(
          '“Selected apps outside VPN” is on now: VPN can be hidden only from apps in the “Apps outside VPN” list. '
          'To hide VPN from another app, add it there first.',
        ),
        findsOneWidget,
      );
      expect(find.text('Telegram'), findsOneWidget);
      expect(find.text('Chrome'), findsNothing);
      expect(find.byKey(const Key('apps-show-system')), findsNothing);
      // В выборе «Мимо VPN» переключателей «Скрыть VPN» больше нет — только отдельный пункт.
      expect(find.byType(Switch), findsNothing);
      await tester.tap(find.byKey(const Key('app-org.telegram.messenger')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('apps-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'hidden_apps': ['org.telegram.messenger'],
      });
    },
  );

  testWidgets('leaving the app picker keeps the switch off and says so', (
    tester,
  ) async {
    final p = panelWith();
    final h = await openDeviceSettings(tester, p);
    await scrollTo(tester, find.byKey(const Key('setting-direct_apps_on')));
    await tester.tap(find.byKey(const Key('setting-direct_apps_on')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('apps-search')), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(p.requests('PATCH /v1/devices/11/settings'), isEmpty);
    expect(
      find.text(
        '“Selected apps outside VPN” was not enabled. Add items to its list first.',
      ),
      findsOneWidget,
    );
    expect(h.services.account.deviceInfo!.settings['direct_apps_on'], isFalse);
    expect(
      h.services.log.entries.map((e) => e.message),
      contains(
        'device setting direct_apps_on stays off: nothing chosen in direct_apps',
      ),
    );
  });

  testWidgets(
    'switching to the other app mode: its own list, the first switches off (“Also turned off”), lists are kept',
    (tester) async {
      final p = panelWith(
        {
          'vpn_apps_on': true,
          'vpn_apps': [
            'org.telegram.messenger',
            'com.tayravpn.app',
            'com.gone.app',
          ],
          'direct_apps': ['com.android.chrome'],
        },
        ['vpn_apps_on'],
      );
      final h = await openDeviceSettings(tester, p);
      await scrollTo(tester, find.byKey(const Key('setting-vpn_apps')));
      expect(find.text('3 entries'), findsOneWidget);
      await tester.tap(find.byKey(const Key('setting-vpn_apps')));
      await tester.pumpAndSettle();
      expect(find.text('Not installed on this phone'), findsOneWidget);
      expect(find.text('Tayra always works through the VPN'), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      // «Мимо VPN» со своим (непустым) списком — только переключатель; «через VPN» выключается сам.
      await scrollTo(tester, find.byKey(const Key('setting-direct_apps_on')));
      await tester.tap(find.byKey(const Key('setting-direct_apps_on')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('apps-search')), findsNothing);
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'direct_apps_on': true,
      });
      expect(
        find.textContaining('Also turned off: Only selected apps through VPN'),
        findsOneWidget,
      );
      final st = h.services.account.deviceInfo!.settings;
      expect(st['vpn_apps_on'], isFalse);
      expect(st['vpn_apps'], hasLength(3));
      expect(st['direct_apps'], ['com.android.chrome']);
    },
  );

  testWidgets(
    'an entry typed without “+” is saved; the syntax is shown; removed entries are named',
    (tester) async {
      final p = panelWith(
        {
          'vpn_routes_on': true,
          'vpn_routes': ['maps.example.com'],
        },
        const [],
        {
          'vpn_routes': ['maps.example.com'],
        },
      );
      await openDeviceSettings(tester, p);
      await tester.tap(find.byKey(const Key('setting-direct_routes_on')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('list-syntax')), findsOneWidget);
      expect(find.textContaining('*.example.com — the same'), findsOneWidget);
      // Полевой отчёт 0.1.3: запись введена, «+» не нажат — «Сохранить» берёт и её.
      await tester.enterText(
        find.byKey(const Key('list-input')),
        'maps.example.com, 192.0.2.0/24',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('list-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'direct_routes_on': true,
        'direct_routes': ['maps.example.com', '192.0.2.0/24'],
      });
      expect(find.byKey(const Key('list-input')), findsNothing);
      expect(
        find.text('Removed from “Through VPN”: maps.example.com'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'the last entry of “Through VPN” can be removed: a hint, not a block; the panel turns the mode off (“Also turned off”)',
    (tester) async {
      final p = panelWith(
        {
          'vpn_routes_on': true,
          'vpn_routes': ['2ip.io'],
        },
        ['vpn_routes_on'],
      );
      final h = await openDeviceSettings(tester, p);
      await tester.tap(find.byKey(const Key('setting-vpn_routes')));
      await tester.pumpAndSettle();
      // Полевой отчёт 0.1.4: подсказка вместо запрета, «Сохранить» доступно и с пустым списком.
      expect(
        find.text(
          'An empty list will turn off “Only selected sites through VPN”.',
        ),
        findsOneWidget,
      );
      await tester.tap(find.byTooltip('Remove'));
      await tester.pumpAndSettle();
      final save = find.byKey(const Key('list-save'));
      expect(tester.widget<TextButton>(save).onPressed, isNotNull);
      await tester.tap(save);
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'vpn_routes': <String>[],
      });
      expect(find.byKey(const Key('list-input')), findsNothing);
      expect(
        find.text('Also turned off: Only selected sites through VPN'),
        findsOneWidget,
      );
      expect(h.services.account.deviceInfo!.settings['vpn_routes_on'], isFalse);
      // Режим выключен, строка его списка остаётся — пустой.
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-vpn_routes')),
          matching: find.text('0 entries'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'the only “Through VPN” entry added to “Outside VPN”: saved, the move and the switched-off mode are named',
    (tester) async {
      final p = panelWith(
        {
          'vpn_routes_on': true,
          'vpn_routes': ['2ip.io'],
          'direct_routes_on': true,
          'direct_routes': ['bank.example.kz'],
        },
        ['vpn_routes_on'],
        {
          'vpn_routes': ['2ip.io'],
        },
      );
      await openDeviceSettings(tester, p);
      await tester.tap(find.byKey(const Key('setting-direct_routes')));
      await tester.pumpAndSettle();
      // «Сайты мимо VPN» тоже нужен непустой список (0.1.7: «Мимо VPN — 0 записей» при включённом) — подсказка есть.
      expect(
        find.text('An empty list will turn off “Sites outside VPN”.'),
        findsOneWidget,
      );
      await tester.enterText(find.byKey(const Key('list-input')), '2ip.io');
      await tester.tap(find.byKey(const Key('list-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'direct_routes': ['bank.example.kz', '2ip.io'],
      });
      expect(
        find.text(
          'Also turned off: Only selected sites through VPN\n'
          'Removed from “Through VPN”: 2ip.io',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'the last app of “Only selected apps through VPN” can be unchecked: a hint, saved, the mode turns off',
    (tester) async {
      final p = panelWith(
        {
          'vpn_apps_on': true,
          'vpn_apps': ['org.telegram.messenger'],
        },
        ['vpn_apps_on'],
      );
      await openDeviceSettings(tester, p);
      await scrollTo(tester, find.byKey(const Key('setting-vpn_apps')));
      await tester.tap(find.byKey(const Key('setting-vpn_apps')));
      await tester.pumpAndSettle();
      expect(
        find.text(
          'An empty list will turn off “Only selected apps through VPN”.',
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('app-org.telegram.messenger')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('apps-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'vpn_apps': <String>[],
      });
      expect(
        find.text('Also turned off: Only selected apps through VPN'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'turning a mode on and saving an empty list sends nothing: “not turned on”',
    (tester) async {
      final p = panelWith();
      final h = await openDeviceSettings(tester, p);
      await tester.tap(find.byKey(const Key('setting-vpn_routes_on')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('list-save')));
      await tester.pumpAndSettle();
      expect(p.requests('PATCH /v1/devices/11/settings'), isEmpty);
      expect(find.byKey(const Key('list-input')), findsNothing);
      expect(
        find.text(
          '“Only selected sites through VPN” was not enabled. Add items to its list first.',
        ),
        findsOneWidget,
      );
      expect(h.services.account.deviceInfo!.settings['vpn_routes_on'], isFalse);
    },
  );

  testWidgets('a save error keeps the list editor open with the entries', (
    tester,
  ) async {
    final p = panelWith({
      'direct_routes_on': true,
      'direct_routes': ['bank.example.kz'],
    });
    p.on(
      'PATCH /v1/devices/11/settings',
      400,
      jsonEncode({
        'error': 'invalid setting value: direct_routes: "https://x/" is not a valid site name',
        'code': 'setting_value_invalid',
        'params': {'key': 'direct_routes'},
      }),
    );
    await openDeviceSettings(tester, p);
    await tester.tap(find.byKey(const Key('setting-direct_routes')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('list-input')), 'https://x/');
    await tester.tap(find.byKey(const Key('list-save')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('list-input')), findsOneWidget);
    expect(find.text('https://x/'), findsOneWidget);
    expect(find.text('bank.example.kz'), findsOneWidget);
    expect(find.textContaining('“Outside VPN”'), findsWidgets);
  });

  testWidgets(
    'with the VPN connected the service applies the new settings: “Settings applied”',
    (tester) async {
      final p = panelWith();
      final h = await openDeviceSettings(tester, p);
      h.bridge.controller!.onStatus(
        vpnStatus(VpnStateKind.connected, since: 1),
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('setting-lan_bypass')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'lan_bypass': false,
      });
      expect(
        find.textContaining('Settings saved. They will take effect the next'),
        findsNothing,
      );
      h.bridge.controller!.onStatus(
        vpnStatus(
          VpnStateKind.connected,
          since: 1,
          settingsApply: VpnSettingsApply(
            atMillis: DateTime.now().millisecondsSinceEpoch,
            result: 'applied',
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.text('Settings applied. VPN is using the updated configuration.'),
        findsOneWidget,
      );
    },
  );

  testWidgets('while the service applies the new settings the switches are locked with a progress bar; '
      '“Settings applied” only on the result; timings in the log', (tester) async {
    final p = panelWith();
    final h = await openDeviceSettings(tester, p);
    h.bridge.controller!.onStatus(vpnStatus(VpnStateKind.connected, since: 1));
    await tester.pump();
    // Лента после сохранения — новая (другой ETag): службе есть что применять.
    p.routes['GET /sub/devtok11'] = (_) => reply(
      200,
      contract('native-v1-app-trojan-pinned'),
      headers: {'etag': '"e9"'},
    );
    await tester.tap(find.byKey(const Key('setting-lan_bypass')));
    for (var i = 0; i < 10; i++) {
      await tester.pump(const Duration(milliseconds: 50));
    }
    expect(p.lastBody('PATCH /v1/devices/11/settings'), {'lan_bypass': false});
    SwitchListTile tile() => tester.widget<SwitchListTile>(
      find.byKey(const Key('setting-lan_bypass')),
    );
    expect(find.byKey(const Key('device-settings-applying')), findsOneWidget);
    expect(tile().onChanged, isNull);
    // Служба меняет туннель: всё ещё применяется, сообщения нет.
    h.bridge.controller!.onStatus(
      vpnStatus(VpnStateKind.reconnecting, since: 1),
    );
    await tester.pump();
    expect(tile().onChanged, isNull);
    expect(find.textContaining('Settings applied'), findsNothing);
    h.bridge.controller!.onStatus(
      vpnStatus(
        VpnStateKind.connected,
        since: 1,
        settingsApply: VpnSettingsApply(
          atMillis: DateTime.now().millisecondsSinceEpoch,
          result: 'applied',
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.text('Settings applied. VPN is using the updated configuration.'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('device-settings-applying')), findsNothing);
    expect(tile().onChanged, isNotNull);
    final log = h.services.log.entries.map((e) => e.message).join('\n');
    expect(log, contains('device settings: PATCH answered in '));
    expect(
      log,
      contains('device settings: the vpn service refreshed the feed in '),
    );
    expect(log, contains('(new feed)'));
    expect(log, contains('device settings: the vpn service reported applied '));
  });

  testWidgets(
    'while the service replaces the tunnel (reconnecting) nothing can be saved: a request then would wait for DNS',
    (tester) async {
      final p = panelWith();
      final h = await openDeviceSettings(tester, p);
      SwitchListTile tile() => tester.widget<SwitchListTile>(
        find.byKey(const Key('setting-lan_bypass')),
      );
      h.bridge.controller!.onStatus(
        vpnStatus(VpnStateKind.connected, since: 1),
      );
      await tester.pump();
      expect(tile().onChanged, isNotNull);
      h.bridge.controller!.onStatus(
        vpnStatus(VpnStateKind.reconnecting, since: 1),
      );
      await tester.pump();
      expect(tile().onChanged, isNull);
      expect(find.byKey(const Key('device-settings-applying')), findsOneWidget);
      h.bridge.controller!.onStatus(
        vpnStatus(VpnStateKind.connected, since: 1),
      );
      await tester.pumpAndSettle();
      expect(tile().onChanged, isNotNull);
      expect(find.byKey(const Key('device-settings-applying')), findsNothing);
      expect(p.requests('PATCH /v1/devices/11/settings'), isEmpty);
    },
  );

  testWidgets(
    'no apply result from the service: the switches are available again after the wait, with a log line',
    (tester) async {
      final p = panelWith();
      final h = await openDeviceSettings(tester, p);
      h.bridge.controller!.onStatus(
        vpnStatus(VpnStateKind.connected, since: 1),
      );
      await tester.pump();
      p.routes['GET /sub/devtok11'] = (_) => reply(
        200,
        contract('native-v1-app-trojan-pinned'),
        headers: {'etag': '"e9"'},
      );
      await tester.tap(find.byKey(const Key('setting-lan_bypass')));
      for (var i = 0; i < 10; i++) {
        await tester.pump(const Duration(milliseconds: 50));
      }
      expect(find.byKey(const Key('device-settings-applying')), findsOneWidget);
      await tester.pump(settingsApplyWait);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('device-settings-applying')), findsNothing);
      expect(
        h.services.log.entries.map((e) => e.message).join('\n'),
        contains('no apply result from the vpn service in 60 s after saving'),
      );
    },
  );

  testWidgets(
    'with the VPN off: “They will take effect the next time you connect”',
    (tester) async {
      final p = panelWith();
      await openDeviceSettings(tester, p);
      await tester.tap(find.byKey(const Key('setting-lan_bypass')));
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Settings saved. They will take effect the next time you connect.',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    '“No internet” with its own list; an app moved from “Apps through VPN” is named; the kill switch is a toggle',
    (tester) async {
      final p = panelWith(
        {
          'vpn_apps_on': true,
          'vpn_apps': ['org.telegram.messenger', 'com.android.chrome'],
        },
        const [],
        {
          'vpn_apps': ['com.android.chrome'],
        },
      );
      await openDeviceSettings(tester, p);
      await scrollTo(tester, find.byKey(const Key('setting-blocked_apps_on')));
      await tester.tap(find.byKey(const Key('setting-blocked_apps_on')));
      await tester.pumpAndSettle();
      // Пустой «Без интернета» — сначала выбор; сохранить можно и одно приложение.
      expect(find.byKey(const Key('apps-search')), findsOneWidget);
      await tester.tap(find.byKey(const Key('app-com.android.chrome')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('apps-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'blocked_apps_on': true,
        'blocked_apps': ['com.android.chrome'],
      });
      expect(
        find.text('Removed from “Apps through VPN”: com.android.chrome'),
        findsOneWidget,
      );
      await scrollTo(tester, find.byKey(const Key('setting-app_kill_switch')));
      await tester.tap(find.byKey(const Key('setting-app_kill_switch')));
      await tester.pumpAndSettle();
      expect(p.lastBody('PATCH /v1/devices/11/settings'), {
        'app_kill_switch': true,
      });
    },
  );

  testWidgets('installed apps not readable: the text of the code and retry', (
    tester,
  ) async {
    final p = panelWith();
    final h = await openDeviceSettings(tester, p);
    h.platform.appsError = 'apps_list_unavailable';
    await scrollTo(tester, find.byKey(const Key('setting-vpn_apps_on')));
    await tester.tap(find.byKey(const Key('setting-vpn_apps_on')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Could not get the list of installed apps'),
      findsOneWidget,
    );
    h.platform.appsError = null;
    await tester.tap(find.byKey(const Key('apps-retry')));
    await tester.pumpAndSettle();
    expect(find.text('Telegram'), findsOneWidget);
    expect(h.platform.appsCalls, 2);
  });

  test('setting errors name settings by their titles; unknown keys stay', () {
    final l = lookupAppLocalizations(const Locale('ru'));
    String? title(String k) =>
        {'apps_mode': 'VPN для приложений', 'apps': 'Список приложений'}[k];
    expect(
      errorText(
        l,
        code: 'settings_conflict',
        message: 'x',
        params: {'keys': 'apps_mode, apps'},
        settingTitle: title,
      ),
      'Эти настройки несовместимы: «VPN для приложений», «Список приложений». Измените одну из них.',
    );
    expect(
      errorText(
        l,
        code: 'settings_conflict',
        message: 'x',
        params: {
          'keys': ['apps', 'future_key'],
        },
        settingTitle: title,
      ),
      contains('«Список приложений», future_key.'),
    );
    expect(
      errorText(
        l,
        code: 'setting_value_invalid',
        message: 'x',
        params: {'key': 'apps_mode'},
        settingTitle: title,
      ),
      'Неверное значение настройки «VPN для приложений». Выберите значение из списка.',
    );
    // Без названий — ключи, как раньше.
    expect(
      errorText(
        l,
        code: 'settings_conflict',
        message: 'x',
        params: {'keys': 'apps_mode, apps'},
      ),
      contains('apps_mode, apps'),
    );
  });

  group('vpn permission intro', () {
    Future<(Harness, List<bool>)> pumpIntro(WidgetTester tester) async {
      final h = await harness(settings: {'language': 'ru'});
      // Разрешения VPN ещё нет: системное окно будет, пояснение перед ним нужно.
      h.bridge.permissionNeeded = true;
      final results = <bool>[];
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('ru'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Builder(
            builder: (context) => TextButton(
              key: const Key('go'),
              onPressed: () async => results.add(
                await showVpnPermissionIntroIfNeeded(context, h.services),
              ),
              child: const Text('go'),
            ),
          ),
        ),
      );
      return (h, results);
    }

    testWidgets('shown once: “Continue” writes the mark', (tester) async {
      final (h, results) = await pumpIntro(tester);
      expect(h.services.settings.toggle(vpnPermissionIntroShownKey), isFalse);
      await tester.tap(find.byKey(const Key('go')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-permission-intro')), findsOneWidget);
      expect(
        find.textContaining('Мы не просматриваем Ваш трафик'),
        findsOneWidget,
      );
      expect(find.textContaining('Нажмите «ОК»'), findsOneWidget);
      await tester.tap(find.byKey(const Key('vpn-permission-intro-continue')));
      await tester.pumpAndSettle();
      expect(results, [true]);
      expect(h.services.settings.toggle(vpnPermissionIntroShownKey), isTrue);
      await tester.tap(find.byKey(const Key('go')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-permission-intro')), findsNothing);
      expect(results, [true, true]);
    });

    testWidgets('“Cancel”: no connection, shown again next time', (
      tester,
    ) async {
      final (h, results) = await pumpIntro(tester);
      await tester.tap(find.byKey(const Key('go')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('vpn-permission-intro-cancel')));
      await tester.pumpAndSettle();
      expect(results, [false]);
      expect(h.services.settings.toggle(vpnPermissionIntroShownKey), isFalse);
      expect(
        h.services.log.entries.map((e) => e.message),
        contains('vpn permission intro dismissed: not connecting'),
      );
      await tester.tap(find.byKey(const Key('go')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-permission-intro')), findsOneWidget);
    });

    testWidgets('permission already granted: no window, the mark stays', (
      tester,
    ) async {
      final (h, results) = await pumpIntro(tester);
      h.bridge.permissionNeeded = false;
      await tester.tap(find.byKey(const Key('go')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-permission-intro')), findsNothing);
      expect(results, [true]);
      expect(h.services.settings.toggle(vpnPermissionIntroShownKey), isFalse);
      expect(
        h.services.log.entries.map((e) => e.message),
        contains(
          'vpn permission intro skipped: the permission is already granted',
        ),
      );
    });

    testWidgets('home “Connect”: intro before the system request', (
      tester,
    ) async {
      final h = await harness(
        token: 't',
        device: deviceRecord(),
        settings: {'language': 'ru'},
      );
      h.bridge.permissionNeeded = true;
      await tester.pumpWidget(TayraApp(services: h.services));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('vpn-permission-intro')), findsOneWidget);
      // «Отмена» — ни запроса разрешения, ни подключения.
      await tester.tap(find.byKey(const Key('vpn-permission-intro-cancel')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, isNot(contains('permission')));
      expect(h.bridge.calls, isNot(contains('connect')));
      // «Продолжить» — системный запрос и подключение; разрешение выдано — окна больше нет.
      await tester.tap(find.byKey(const Key('vpn-toggle')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('vpn-permission-intro-continue')));
      await tester.pumpAndSettle();
      expect(h.bridge.calls, containsAllInOrder(['permission', 'connect']));
    });
  });
}
