// Протокол под кнопкой (VPN-system docs/19, «Главный экран»): «Авто» и протоколы, которые есть у нод выбранного места.
// Значения — настройка устройства `protocol` (GET /v1/settings: варианты и их названия на языке ответа); какие профили
// native-v1 входят в значение — как на панели (internal/subscription/protocolsetting.go). Выбор применяет приложение
// по отметкам ленты (`choice_protocol`, решение Д5).
//
// Чистый Dart: проверяет test/protocols_test.dart.

import 'package:tayra_api/tayra_api.dart';

import '../vpn/vpn_controller.dart';

/// Значение «Авто».
const protocolAuto = 'auto';

/// Профили native-v1 в значении настройки `protocol` (кроме `auto`: в него входят все).
const protocolSettingProfiles = <String, List<String>>{
  'vless': ['vless_reality', 'vless_xhttp', 'vless_tls'],
  'hysteria2': ['hysteria2'],
  'shadowsocks': ['ss_shadowtls', 'shadowsocks'],
  'vless_reality': ['vless_reality'],
  'vless_xhttp': ['vless_xhttp'],
  'trojan': ['trojan'],
  'tuic': ['tuic'],
  'anytls': ['anytls'],
  'amneziawg': ['amneziawg'],
};

/// Прежнее общее значение «любой VLESS»: в панели оно показывается, только если уже выбрано — отдельные профили
/// VLESS точнее (docs/19 перечисляет VLESS Reality и XHTTP по отдельности).
const _legacyUmbrella = {'vless'};

bool profileMatches(String protocol, String profile) =>
    protocol == protocolAuto ||
    (protocolSettingProfiles[protocol]?.contains(profile) ?? false);

/// Варианты панели протоколов: «Авто», затем значения [settingValues] (порядок ответа панели), у которых есть профиль
/// среди [profiles]. Значение без известных профилей (новое на панели) пропускается — его здесь не применить.
List<String> protocolChoices(
  List<String> settingValues,
  Set<String> profiles, {
  required String current,
}) => [
  protocolAuto,
  for (final v in settingValues)
    if (v != protocolAuto &&
        (protocolSettingProfiles[v]?.any(profiles.contains) ?? false) &&
        (!_legacyUmbrella.contains(v) || v == current))
      v,
];

/// Профили нод места в ленте: место null — все ноды; у входа — знакомые этой версии движок и профиль.
Set<String> feedProfiles(NativeConfig feed, {String? country, String? city}) =>
    {
      for (final n in feed.nodes)
        if (country == null ||
            (n.country == country &&
                (city == null || city.isEmpty || n.city == city)))
          for (final e in n.endpoints)
            if (e.known) e.profile,
    };

/// Профили места по `GET /v1/servers` (`protocols` у города): место null — все доступные города.
Set<String> serverProfiles(Servers servers, {String? country, String? city}) =>
    {
      for (final c in servers.countries)
        if (c.available && (country == null || c.country == country))
          for (final t in c.cities)
            if (city == null || city.isEmpty || t.city == city)
              for (final p in t.protocols)
                if (knownProfiles.contains(p)) p,
    };

/// Состояние варианта панели протоколов по замерам службы :vpn (VPN-system docs/19: «работает», «не отвечает»,
/// «не проверен»; плюс «недоступен» — сборка не запускает ни один вход этого протокола в месте).
enum ProtocolHealthKind { notChecked, working, notResponding, unavailable }

class ProtocolHealth {
  const ProtocolHealth(this.kind, [this.millis]);

  final ProtocolHealthKind kind;

  /// Лучший замер среди ответивших входов протокола (при [ProtocolHealthKind.working]).
  final int? millis;

  @override
  bool operator ==(Object other) =>
      other is ProtocolHealth && other.kind == kind && other.millis == millis;

  @override
  int get hashCode => Object.hash(kind, millis);

  @override
  String toString() =>
      'ProtocolHealth(${kind.name}${millis == null ? '' : ', $millis ms'})';
}

/// Состояние значения [protocol] настройки по входам выбранного места (`choice_place`; при месте «Авто» — все) и их
/// последним замерам: хоть один ответил — «работает» с лучшим временем; замерены все запускаемые и ни один не ответил
/// — «не отвечает»; запускаемых нет, а входы есть — «недоступен»; иначе (замеров ещё нет, служба без ленты) —
/// «не проверен».
ProtocolHealth protocolHealth(List<VpnVariant> variants, String protocol) {
  final mine = [
    for (final v in variants)
      if (v.choicePlace && profileMatches(protocol, v.profile)) v,
  ];
  if (mine.isEmpty) return const ProtocolHealth(ProtocolHealthKind.notChecked);
  final startable = [
    for (final v in mine)
      if (v.status.isEmpty) v,
  ];
  if (startable.isEmpty) {
    return const ProtocolHealth(ProtocolHealthKind.unavailable);
  }
  int? best;
  for (final v in startable) {
    final ms = v.probeMillis;
    if (v.probeOk == true && ms != null && (best == null || ms < best)) {
      best = ms;
    }
  }
  if (best != null) return ProtocolHealth(ProtocolHealthKind.working, best);
  if (startable.every((v) => v.probeOk == false)) {
    return const ProtocolHealth(ProtocolHealthKind.notResponding);
  }
  return const ProtocolHealth(ProtocolHealthKind.notChecked);
}

/// Текущий вариант службы (`current`); туннеля нет — null.
VpnVariant? currentVariant(VpnStatus status) {
  final key = status.current;
  if (key == null) return null;
  for (final v in status.variants) {
    if (v.key == key) return v;
  }
  return null;
}
