// Несохранённые изменения (полевой отчёт 0.1.7): «Назад» на экране с «Сохранить» при изменениях спрашивает
// «Сохранить изменения?» — «Сохранить», «Не сохранять», «Отмена»; отказ панели оставляет экран с введённым. И «Сайты
// мимо VPN» вместе с «Только выбранные сайты через VPN»: подсказка и отметка «и так напрямую».
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/screens/device_settings_screen.dart';

import 'device_settings_test.dart' show openDeviceSettings, panelWith, scrollTo;

const _patch = 'PATCH /v1/devices/11/settings';

Finder get _dialog => find.byKey(const Key('unsaved-dialog'));

void main() {
  testWidgets(
    'list editor: unchanged — back closes at once, without the question',
    (tester) async {
      final p = panelWith({
        'direct_routes_on': true,
        'direct_routes': ['bank.example.kz'],
      });
      await openDeviceSettings(tester, p);
      await tester.tap(find.byKey(const Key('setting-direct_routes')));
      await tester.pumpAndSettle();
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(_dialog, findsNothing);
      expect(find.byKey(const Key('list-input')), findsNothing);
      expect(p.requests(_patch), isEmpty);
    },
  );

  testWidgets(
    'list editor: “Cancel” stays, “Don\'t save” leaves without a PATCH, “Save” saves and leaves',
    (tester) async {
      final p = panelWith({
        'direct_routes_on': true,
        'direct_routes': ['bank.example.kz'],
      });
      await openDeviceSettings(tester, p);
      Future<void> openAndType() async {
        await tester.tap(find.byKey(const Key('setting-direct_routes')));
        await tester.pumpAndSettle();
        // Введено в поле, но не добавлено «+» — тоже несохранённое.
        await tester.enterText(
          find.byKey(const Key('list-input')),
          'maps.example.com',
        );
        await tester.pump();
      }

      await openAndType();
      // Стрелка в заголовке.
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(_dialog, findsOneWidget);
      expect(find.text('Save changes?'), findsOneWidget);
      await tester.tap(find.byKey(const Key('unsaved-cancel')));
      await tester.pumpAndSettle();
      expect(_dialog, findsNothing);
      expect(find.text('maps.example.com'), findsOneWidget);
      // Системный «Назад» (жест или кнопка) — тот же вопрос; «Не сохранять» — экран закрыт, PATCH нет.
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(_dialog, findsOneWidget);
      await tester.tap(find.byKey(const Key('unsaved-discard')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('list-input')), findsNothing);
      expect(p.requests(_patch), isEmpty);

      await openAndType();
      await tester.pageBack();
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('unsaved-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody(_patch), {
        'direct_routes': ['bank.example.kz', 'maps.example.com'],
      });
      expect(find.byKey(const Key('list-input')), findsNothing);
      expect(
        find.descendant(
          of: find.byKey(const Key('setting-direct_routes')),
          matching: find.text('2 entries'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'list editor: “Save” from the question fails at the panel — the editor stays with the entries',
    (tester) async {
      final p = panelWith({
        'direct_routes_on': true,
        'direct_routes': ['bank.example.kz'],
      });
      p.on(
        _patch,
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
      await tester.pump();
      await tester.pageBack();
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('unsaved-save')));
      await tester.pumpAndSettle();
      expect(p.requests(_patch), hasLength(1));
      expect(_dialog, findsNothing);
      expect(find.byKey(const Key('list-input')), findsOneWidget);
      expect(find.text('https://x/'), findsOneWidget);
      expect(find.textContaining('“Outside VPN”'), findsWidgets);
    },
  );

  testWidgets(
    'app picker: changed checks ask on back; “Save” saves, a panel refusal keeps the picker',
    (tester) async {
      final p = panelWith({
        'direct_apps_on': true,
        'direct_apps': ['com.android.chrome'],
      });
      final errorBody = jsonEncode({
        'error': 'invalid setting value: direct_apps',
        'code': 'setting_value_invalid',
        'params': {'key': 'direct_apps'},
      });
      final ok = p.routes[_patch]!;
      p.on(_patch, 400, errorBody);
      await openDeviceSettings(tester, p);
      await scrollTo(tester, find.byKey(const Key('setting-direct_apps')));
      await tester.tap(find.byKey(const Key('setting-direct_apps')));
      await tester.pumpAndSettle();
      // Без изменений — назад сразу.
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(_dialog, findsNothing);
      expect(find.byKey(const Key('apps-search')), findsNothing);

      await tester.tap(find.byKey(const Key('setting-direct_apps')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('app-org.telegram.messenger')));
      await tester.pumpAndSettle();
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(_dialog, findsOneWidget);
      await tester.tap(find.byKey(const Key('unsaved-save')));
      await tester.pumpAndSettle();
      // Отказ панели: выбор остаётся открытым с отметками.
      expect(p.requests(_patch), hasLength(1));
      expect(find.byKey(const Key('apps-search')), findsOneWidget);
      expect(find.text('2 apps selected'), findsOneWidget);
      // Панель снова принимает: «Сохранить» сверху — сохранено, выбор закрыт.
      p.routes[_patch] = ok;
      await tester.tap(find.byKey(const Key('apps-save')));
      await tester.pumpAndSettle();
      expect(p.lastBody(_patch), {
        'direct_apps': ['com.android.chrome', 'org.telegram.messenger'],
      });
      expect(find.byKey(const Key('apps-search')), findsNothing);
    },
  );

  testWidgets(
    'both site modes on: a hint under “Sites outside VPN” and “goes directly anyway” in the editor',
    (tester) async {
      final p = panelWith({
        'vpn_routes_on': true,
        'vpn_routes': ['google.com'],
        'direct_routes_on': true,
        'direct_routes': ['maps.google.com', 'bank.example.kz'],
      });
      await openDeviceSettings(tester, p);
      expect(find.byKey(const Key('direct-inside-vpn')), findsOneWidget);
      expect(
        find.text(
          'Now works only for subdomains of the sites in “Through VPN”: everything else goes directly anyway.',
        ),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('setting-direct_routes')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('list-direct-inside-vpn')), findsOneWidget);
      expect(
        find.byKey(const Key('already-direct-bank.example.kz')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('already-direct-maps.google.com')),
        findsNothing,
      );
      expect(find.text('goes directly anyway'), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      // «Только выбранные сайты» выключен — подсказки и отметок нет.
      await tester.tap(find.byKey(const Key('setting-vpn_routes_on')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('direct-inside-vpn')), findsNothing);
      await tester.tap(find.byKey(const Key('setting-direct_routes')));
      await tester.pumpAndSettle();
      expect(find.text('goes directly anyway'), findsNothing);
    },
  );

  test('alreadyDirect: only entries more specific than “Through VPN” act', () {
    expect(alreadyDirect('maps.google.com', ['google.com']), isFalse);
    expect(alreadyDirect('*.Maps.Google.com', ['google.com']), isFalse);
    expect(alreadyDirect('google.com', ['maps.google.com']), isTrue);
    expect(alreadyDirect('notgoogle.com', ['google.com']), isTrue);
    expect(alreadyDirect('10.1.0.0/16', ['10.0.0.0/8']), isFalse);
    expect(alreadyDirect('10.1.2.3', ['10.0.0.0/8']), isFalse);
    expect(alreadyDirect('192.0.2.0/24', ['10.0.0.0/8', 'google.com']), isTrue);
    expect(alreadyDirect('2001:db8:1::/48', ['2001:db8::/32']), isFalse);
    expect(alreadyDirect('2001:db8:1::/48', ['10.0.0.0/8']), isTrue);
    // В «Через VPN» есть сети: адрес сайта может оказаться в них — не отмечается.
    expect(alreadyDirect('bank.example.kz', ['10.0.0.0/8']), isFalse);
  });
}
