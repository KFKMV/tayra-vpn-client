// Строки под кнопкой подключения: место текущего входа (флаг, страна, город) и «через VPN не все приложения» (полевой
// отчёт 0.1.3) — по ленте службы.
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/screens/home_screen.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';

NativeConfig feedWith(String mode, List<String> apps) {
  final root = jsonDecode(
    contract('native-v1-app-trojan-pinned'),
  ) as Map<String, Object?>;
  final routing =
      (root['settings']! as Map<String, Object?>)['routing']!
          as Map<String, Object?>;
  routing['apps'] = {'mode': mode, 'list': apps};
  return NativeConfig.fromJson(root);
}

/// Лента с нодами Хельсинки: fi-1 (из образца, без city_local) и, если [second], fi-2 с номером в подписи и без города
/// fi-3.
NativeConfig placesFeed({bool second = false}) {
  final root = jsonDecode(
    contract('native-v1-app-trojan-pinned'),
  ) as Map<String, Object?>;
  final nodes = root['nodes']! as List<Object?>;
  if (second) {
    final fi1 = nodes[1]! as Map<String, Object?>;
    fi1['label'] = '🇫🇮 Хельсинки 1';
    fi1['city_local'] = <String, Object?>{'ru': 'Хельсинки'};
    nodes.add({...fi1, 'name': 'fi-2', 'label': '🇫🇮 Хельсинки 2'});
    nodes.add({
      ...fi1,
      'name': 'fi-3',
      'label': '🇫🇮 fi-3',
      'city': '',
      'city_local': <String, Object?>{},
    });
  }
  return NativeConfig.fromJson(root);
}

VpnVariant at(String node, String country, String city) => VpnVariant(
  key: '$node/x',
  node: node,
  country: country,
  city: city,
  profile: 'vless_xhttp',
  profileLabel: 'VLESS XHTTP',
  choicePlace: true,
  choiceProtocol: true,
  status: '',
);

void main() {
  test('connected place: flag, country and city of the current entry, number when the city has several nodes', () {
    const ru = {'DE': 'Германия', 'FI': 'Финляндия'};
    ({String? line, String? note}) place(
      VpnVariant v,
      NativeConfig? feed, {
      String lang = 'ru',
    }) => connectedPlace(
      v,
      feed,
      countryName: (c) => ru[c] ?? c,
      cityName: (country, city) => 'servers:$city',
      lang: lang,
    );
    expect(place(at('de-1', 'DE', 'Nuremberg'), placesFeed()), (
      line: '🇩🇪 Германия · Нюрнберг',
      note: null,
    ));
    // Перевода города нет — по-английски, как в уведомлении.
    expect(
      place(at('fi-1', 'FI', 'Helsinki'), placesFeed()).line,
      '🇫🇮 Финляндия · Helsinki',
    );
    expect(
      place(at('fi-2', 'FI', 'Helsinki'), placesFeed(second: true)).line,
      '🇫🇮 Финляндия · Хельсинки 2',
    );
    expect(
      place(at('fi-1', 'FI', 'Helsinki'), placesFeed(second: true)).line,
      '🇫🇮 Финляндия · Хельсинки 1',
    );
    // Без города — страна (и заметка в журнал); нет и страны — строки нет.
    final noCity = place(at('fi-3', 'FI', ''), placesFeed(second: true));
    expect(noCity.line, '🇫🇮 Финляндия');
    expect(noCity.note, contains('no city for node fi-3'));
    final none = place(at('zz-1', '', ''), placesFeed());
    expect(none.line, isNull);
    expect(none.note, contains('no country for node zz-1'));
    // Ноды нет в ленте интерфейса — место из входа службы, без номера, с заметкой.
    final away = place(at('fi-9', 'FI', 'Helsinki'), placesFeed());
    expect(away.line, '🇫🇮 Финляндия · servers:Helsinki');
    expect(away.note, contains('not in the app feed'));
    expect(place(at('fi-9', 'FI', 'Helsinki'), null).line, isNotNull);
  });

  test('only, bypass, all and no feed', () {
    final ru = lookupAppLocalizations(const Locale('ru'));
    final en = lookupAppLocalizations(const Locale('en'));
    expect(
      appsLine(ru, feedWith('only', ['a.b', 'c.d'])),
      'Через VPN только 2 приложения',
    );
    expect(
      appsLine(ru, feedWith('only', ['a.b'])),
      'Через VPN только 1 приложение',
    );
    expect(appsLine(en, feedWith('bypass', ['a.b'])), '1 app goes outside VPN');
    expect(
      appsLine(ru, feedWith('bypass', List.generate(5, (i) => 'a.b$i'))),
      '5 приложений мимо VPN',
    );
    expect(appsLine(ru, feedWith('bypass', [])), isNull);
    expect(appsLine(ru, feedWith('all', [])), isNull);
    expect(appsLine(ru, null), isNull);
  });

  test('blocking line: apps, kill switch for all, problems; nothing while the vpn works', () {
    final ru = lookupAppLocalizations(const Locale('ru'));
    VpnStatus st(VpnStateKind k, VpnBlocking? b) => vpnStatus(k, blocking: b);
    VpnBlocking b({
      bool active = true,
      bool all = false,
      int apps = 3,
      String? problem,
    }) => VpnBlocking(
      active: active,
      allExcept: all,
      apps: apps,
      killSwitch: all,
      problem: problem,
    );
    expect(blockingLine(ru, st(VpnStateKind.disconnected, b())), (
      'Tayra блокирует 3 приложения',
      false,
    ));
    // Windows: kill switch службы держит без туннеля — строка ошибкой, в любом состоянии (и при переподключении).
    for (final k in [VpnStateKind.failed, VpnStateKind.reconnecting]) {
      final held = vpnStatus(k)
        ..hold = VpnHold(reason: killSwitchHoldReason, mode: 'blocked');
      expect(blockingLine(ru, held), (
        'Интернет заблокирован до восстановления VPN. Нажмите «Отключить», чтобы разрешить подключение без VPN.',
        true,
      ));
    }
    expect(blockingLine(ru, st(VpnStateKind.failed, b(apps: 5))), (
      'Tayra блокирует 5 приложений',
      false,
    ));
    expect(
      blockingLine(ru, st(VpnStateKind.disconnected, b(all: true)))!.$1,
      'Интернет без VPN заблокирован для защищённых приложений',
    );
    expect(
      blockingLine(
        ru,
        st(
          VpnStateKind.disconnected,
          b(active: false, problem: 'block_vpn_revoked'),
        ),
      ),
      (
        'Блокировка приложений не действует: включён другой VPN или Tayra выключена в настройках VPN.',
        true,
      ),
    );
    expect(
      blockingLine(
        ru,
        st(
          VpnStateKind.disconnected,
          b(active: false, problem: 'block_tun_failed'),
        ),
      )!.$1,
      contains('(block_tun_failed)'),
    );
    expect(blockingLine(ru, st(VpnStateKind.connected, b())), isNull);
    expect(blockingLine(ru, st(VpnStateKind.disconnected, null)), isNull);
    expect(
      blockingLine(ru, st(VpnStateKind.disconnected, b(active: false))),
      isNull,
    );
  });
}
