// Типы ленты native-v1 (GET /sub/{token}?format=native-v1) — схема NativeConfig OpenAPI VPN-system. Поля только
// добавляются, schema_version не меняется: незнакомые поля пропускаются, незнакомые значения строк (движок, профиль,
// причина) сохраняются как есть, а интерфейс показывает такой вход «не поддерживается этой версией приложения».
// toJson повторяет форму ответа сервера (необязательные поля — только если были): тест сверяет её с образцами
// contract/native-v1, так ни одно поле не теряется незаметно.

import 'json_reader.dart';

/// Версия контракта, которую понимает эта сборка.
const nativeSchemaVersion = 1;

/// Движки входов, известные этой версии контракта.
const knownEngines = {'xray', 'sing-box', 'amneziawg', 'wireguard'};

/// Профили входов, известные этой версии контракта, по порядку показа.
const knownProfiles = [
  'vless_reality',
  'vless_xhttp',
  'vless_tls',
  'trojan',
  'hysteria2',
  'ss_shadowtls', //
  'shadowsocks', 'tuic', 'anytls', 'amneziawg', 'wireguard',
];

/// Причины недоступности входа, известные этой версии контракта.
const knownUnavailableReasons = {
  'primary_tcp_unreachable',
  'device_key_required',
  'peer_on_other_node',
  'peer_gateway_unavailable', //
};

class NativeConfig {
  NativeConfig({
    required this.schemaVersion,
    required this.active,
    required this.vpnBlocked,
    required this.overDeviceLimit,
    required this.expiresAt,
    required this.updateMinutes,
    required this.nodeSelection,
    required this.pinned,
    required this.pinUnavailable,
    required this.settings,
    required this.requirements,
    required this.placeOrder,
    required this.choice,
    required this.nodes,
  });

  /// Разбор тела ленты; другая schema_version — [FormatException] (приложению нужно обновиться).
  factory NativeConfig.fromJson(Object? json) {
    final r = JsonReader.of(json, 'native-v1');
    final version = r.integer('schema_version');
    if (version != nativeSchemaVersion) {
      throw FormatException(
        'native-v1.schema_version: $version, this build understands $nativeSchemaVersion',
      );
    }
    return NativeConfig(
      schemaVersion: version,
      active: r.boolean('active'),
      vpnBlocked: r.boolean('vpn_blocked'),
      overDeviceLimit: r.boolean('over_device_limit'),
      expiresAt: r.dateTime('expires_at'),
      updateMinutes: r.integer('update_minutes'),
      nodeSelection: r.string('node_selection'),
      pinned: r.boolean('pinned'),
      pinUnavailable: r.boolean('pin_unavailable'),
      settings: r.has('settings')
          ? AppSettings.fromJson(r.object('settings'))
          : null,
      requirements: NativeRequirements.fromJson(r.object('requirements')),
      placeOrder: r.object('place_order').string('rule'),
      choice: NativeChoice.fromJson(r.object('choice')),
      nodes: r.list(
        'nodes',
        (v, p) => NativeNode.fromJson(JsonReader.of(v, p)),
      ),
    );
  }

  final int schemaVersion;
  final bool active;
  final bool vpnBlocked;
  final bool overDeviceLimit;
  final DateTime expiresAt;
  final int updateMinutes;
  final String nodeSelection;
  final bool pinned;
  final bool pinUnavailable;
  final AppSettings? settings;
  final NativeRequirements requirements;

  /// Правило порядка мест: nearest, panel, none.
  final String placeOrder;
  final NativeChoice choice;
  final List<NativeNode> nodes;

  Map<String, Object?> toJson() => {
    'schema_version': schemaVersion,
    'active': active,
    'vpn_blocked': vpnBlocked,
    'over_device_limit': overDeviceLimit,
    'expires_at': _rfc3339(expiresAt),
    'update_minutes': updateMinutes,
    'node_selection': nodeSelection,
    'pinned': pinned,
    'pin_unavailable': pinUnavailable,
    if (settings != null) 'settings': settings!.toJson(),
    'requirements': requirements.toJson(),
    'place_order': {'rule': placeOrder},
    'choice': choice.toJson(),
    'nodes': [for (final n in nodes) n.toJson()],
  };
}

/// Время как у сервера Go: RFC 3339 без дробной части, если её нет.
String _rfc3339(DateTime t) {
  final s = t.toUtc().toIso8601String();
  return s.endsWith('.000Z') ? '${s.substring(0, s.length - 5)}Z' : s;
}

class NativeRequirements {
  NativeRequirements({
    required this.killSwitch,
    required this.dns,
    required this.ipv6,
    required this.certificateVerification,
  });

  factory NativeRequirements.fromJson(JsonReader r) => NativeRequirements(
    killSwitch: r.boolean('kill_switch'),
    dns: r.string('dns'),
    ipv6: r.string('ipv6'),
    certificateVerification: r.boolean('certificate_verification'),
  );

  final bool killSwitch;
  final String dns;
  final String ipv6;
  final bool certificateVerification;

  Map<String, Object?> toJson() => {
    'kill_switch': killSwitch,
    'dns': dns,
    'ipv6': ipv6,
    'certificate_verification': certificateVerification,
  };
}

class Place {
  Place({required this.country, this.city});

  factory Place.fromJson(JsonReader r) =>
      Place(country: r.string('country'), city: r.optString('city'));

  /// ISO 3166-1 alpha-2.
  final String country;

  /// Город по-английски; null — вся страна.
  final String? city;

  Map<String, Object?> toJson() => {
    'country': country,
    if (city != null) 'city': city,
  };
}

class NativeChoice {
  NativeChoice({required this.place, required this.protocol});

  factory NativeChoice.fromJson(JsonReader r) => NativeChoice(
    place: r.has('place') ? Place.fromJson(r.object('place')) : null,
    protocol: r.string('protocol'),
  );

  /// null — «Авто».
  final Place? place;
  final String protocol;

  Map<String, Object?> toJson() => {
    'place': place?.toJson(),
    'protocol': protocol,
  };
}

class NativeNode {
  NativeNode({
    required this.name,
    required this.label,
    required this.country,
    required this.city,
    required this.cityLocal,
    required this.exitIpv6,
    required this.choicePlace,
    required this.endpoints,
    required this.unavailable,
  });

  factory NativeNode.fromJson(JsonReader r) => NativeNode(
    name: r.string('name'),
    label: r.string('label'),
    country: r.string('country'),
    city: r.string('city'),
    cityLocal: r.stringMap('city_local'),
    exitIpv6: r.boolean('exit_ipv6'),
    choicePlace: r.boolean('choice_place'),
    endpoints: r.list(
      'endpoints',
      (v, p) => NativeEndpoint.fromJson(JsonReader.of(v, p)),
    ),
    unavailable: r.optList(
      'unavailable',
      (v, p) => NativeUnavailable.fromJson(JsonReader.of(v, p)),
    ),
  );

  final String name;
  final String label;
  final String country;
  final String city;

  /// Город на языках интерфейса: код языка → название; переводов нет — пусто.
  final Map<String, String> cityLocal;
  final bool exitIpv6;
  final bool choicePlace;
  final List<NativeEndpoint> endpoints;

  /// null — поля не было (недоступных входов нет).
  final List<NativeUnavailable>? unavailable;

  /// Город на языке [lang]; перевода нет — английское название (так решено в VPN-system docs/02, «Город ноды»).
  String cityFor(String lang) => cityLocal[lang] ?? city;

  Map<String, Object?> toJson() => {
    'name': name,
    'label': label,
    'country': country,
    'city': city,
    'city_local': cityLocal,
    'exit_ipv6': exitIpv6,
    'choice_place': choicePlace,
    'endpoints': [for (final e in endpoints) e.toJson()],
    if (unavailable != null)
      'unavailable': [for (final u in unavailable!) u.toJson()],
  };
}

class NativeEndpoint {
  NativeEndpoint({
    required this.deviceUuid,
    required this.engine,
    required this.profile,
    required this.profileLabel,
    required this.choiceProtocol,
    required this.endpoint,
    required this.credential,
    required this.peer,
  });

  factory NativeEndpoint.fromJson(JsonReader r) => NativeEndpoint(
    deviceUuid: r.string('device_uuid'),
    engine: r.string('engine'),
    profile: r.string('profile'),
    profileLabel: r.string('profile_label'),
    choiceProtocol: r.boolean('choice_protocol'),
    endpoint: ProtocolEndpoint.fromJson(r.object('endpoint')),
    credential: r.string('credential'),
    peer: r.has('peer') ? WgPeer.fromJson(r.object('peer')) : null,
  );

  final String deviceUuid;
  final String engine;
  final String profile;
  final String profileLabel;
  final bool choiceProtocol;
  final ProtocolEndpoint endpoint;
  final String credential;
  final WgPeer? peer;

  /// Движок и профиль знакомы этой версии приложения.
  bool get known =>
      knownEngines.contains(engine) && knownProfiles.contains(profile);

  Map<String, Object?> toJson() => {
    'device_uuid': deviceUuid,
    'engine': engine,
    'profile': profile,
    'profile_label': profileLabel,
    'choice_protocol': choiceProtocol,
    'endpoint': endpoint.toJson(),
    'credential': credential,
    if (peer != null) 'peer': peer!.toJson(),
  };
}

/// Параметры подключения. Секреты (ключи, пароли, адреса) не показываются и не пишутся в журнал (VPN-system
/// docs/19): у типа нет toString с полями.
class ProtocolEndpoint {
  ProtocolEndpoint(
    this._fields, {
    required this.id,
    required this.protocol,
    required this.port,
    this.shadowTls,
    this.udpOverTcp,
    this.awg,
    this.obfs,
    this.hop,
  });

  factory ProtocolEndpoint.fromJson(JsonReader r) {
    final fields = <String, Object?>{};
    for (final k in _stringFields) {
      final v = r.optString(k);
      if (v != null) fields[k] = v;
    }
    final alpn = r.optStrings('alpn');
    if (alpn != null) fields['alpn'] = alpn;
    return ProtocolEndpoint(
      fields,
      id: r.string('id'),
      protocol: r.string('protocol'),
      port: r.integer('port'),
      shadowTls: r.has('shadowtls')
          ? ShadowTlsParams.fromJson(r.object('shadowtls'))
          : null,
      udpOverTcp: r.optInt('udp_over_tcp'),
      awg: r.has('awg') ? AwgParams.fromJson(r.object('awg')) : null,
      obfs: r.has('obfs') ? Hysteria2Obfs.fromJson(r.object('obfs')) : null,
      hop: r.has('hop') ? Hysteria2Hop.fromJson(r.object('hop')) : null,
    );
  }

  static const _stringFields = [
    'host',
    'network',
    'security',
    'server_name',
    'public_key',
    'short_id',
    'flow',
    'path',
    'http_host', //
    'service_name', 'mode', 'certificate', 'ss_method', 'ss_server_key',
  ];

  final Map<String, Object?> _fields;
  final String id;
  final String protocol;
  final int port;
  final ShadowTlsParams? shadowTls;

  /// Версия UDP-over-TCP входа Shadowsocks (сейчас только 2); null — нода UoT не объявила, UDP через вход не идёт
  /// (VPN-system docs/02, «Shadowsocks-2022 + ShadowTLS: UDP»). Применяет ядро (core/engine/singbox).
  final int? udpOverTcp;
  final AwgParams? awg;

  /// Обфускация Salamander входа Hysteria2 (VPN-system docs/02, «Hysteria2: Salamander и смена портов»); null — нет.
  /// Применяет ядро (core/engine/xray); пароль — не в журнал.
  final Hysteria2Obfs? obfs;

  /// Смена UDP-портов входа Hysteria2; null — только основной порт. Применяет ядро.
  final Hysteria2Hop? hop;

  String? get host => _fields['host'] as String?;
  String? get network => _fields['network'] as String?;
  String? get security => _fields['security'] as String?;

  /// Имя в ClientHello входа (TLS, Reality); null — у входа его нет. Не в журнал (параметр сервера).
  String? get serverName => _fields['server_name'] as String?;

  @override
  String toString() => 'ProtocolEndpoint($id, $protocol)';

  Map<String, Object?> toJson() {
    final out = <String, Object?>{'id': id, 'protocol': protocol, 'port': port};
    // Порядок полей как у сервера (internal/protocols.Endpoint) — для сверки с образцом это не важно, но удобно читать.
    const order = [
      'host',
      'network',
      'security',
      'server_name',
      'public_key',
      'short_id',
      'flow',
      'path',
      'http_host', //
      'service_name',
      'mode',
      'alpn',
      'certificate',
      'ss_method',
      'ss_server_key',
    ];
    for (final k in order) {
      if (_fields.containsKey(k)) out[k] = _fields[k];
    }
    if (shadowTls != null) out['shadowtls'] = shadowTls!.toJson();
    if (udpOverTcp != null) out['udp_over_tcp'] = udpOverTcp;
    if (awg != null) out['awg'] = awg!.toJson();
    if (obfs != null) out['obfs'] = obfs!.toJson();
    if (hop != null) out['hop'] = hop!.toJson();
    return out;
  }
}

class Hysteria2Obfs {
  Hysteria2Obfs({required this.type, required this.password});

  factory Hysteria2Obfs.fromJson(JsonReader r) =>
      Hysteria2Obfs(type: r.string('type'), password: r.string('password'));

  final String type;
  final String password;

  @override
  String toString() => 'Hysteria2Obfs($type)';

  Map<String, Object?> toJson() => {'type': type, 'password': password};
}

class Hysteria2Hop {
  Hysteria2Hop({
    required this.from,
    required this.to,
    required this.except,
    required this.interval,
  });

  factory Hysteria2Hop.fromJson(JsonReader r) => Hysteria2Hop(
    from: r.integer('from'),
    to: r.integer('to'),
    except: r.list('except', JsonReader.intItem),
    interval: r.integer('interval'),
  );

  final int from;
  final int to;

  /// UDP-порты других служб ноды внутри диапазона: нода их не перенаправляет, ядро на них не шлёт (VPN-system docs/02,
  /// «Hysteria2: Salamander и смена портов»). Поле обязательно, пустой список — исключений нет.
  final List<int> except;

  /// Секунды между сменами порта.
  final int interval;

  Map<String, Object?> toJson() => {
    'from': from,
    'to': to,
    'except': except,
    'interval': interval,
  };
}

class ShadowTlsParams {
  ShadowTlsParams({
    required this.version,
    required this.serverName,
    required this.password,
  });

  factory ShadowTlsParams.fromJson(JsonReader r) => ShadowTlsParams(
    version: r.integer('version'),
    serverName: r.string('server_name'),
    password: r.string('password'),
  );

  final int version;
  final String serverName;
  final String password;

  @override
  String toString() => 'ShadowTlsParams(v$version)';

  Map<String, Object?> toJson() => {
    'version': version,
    'server_name': serverName,
    'password': password,
  };
}

class AwgParams {
  AwgParams({required this.version, required this.parameters});

  factory AwgParams.fromJson(JsonReader r) => AwgParams(
    version: r.string('version'),
    parameters: r.stringMap('parameters'),
  );

  final String version;
  final Map<String, String> parameters;

  Map<String, Object?> toJson() => {
    'version': version,
    'parameters': parameters,
  };
}

class WgPeer {
  WgPeer({
    required this.protocol,
    required this.address,
    required this.tunnelNet,
    required this.gateway,
    required this.dns,
    required this.allowedIps,
    required this.mtu,
    required this.keepalive,
    required this.ipv6,
  });

  factory WgPeer.fromJson(JsonReader r) => WgPeer(
    protocol: r.string('protocol'),
    address: r.string('address'),
    tunnelNet: r.string('tunnel_net'),
    gateway: r.string('gateway'),
    dns: r.strings('dns'),
    allowedIps: r.strings('allowed_ips'),
    mtu: r.integer('mtu'),
    keepalive: r.integer('keepalive'),
    ipv6: r.boolean('ipv6'),
  );

  final String protocol;
  final String address;
  final String tunnelNet;
  final String gateway;
  final List<String> dns;
  final List<String> allowedIps;
  final int mtu;
  final int keepalive;
  final bool ipv6;

  @override
  String toString() => 'WgPeer($protocol)';

  Map<String, Object?> toJson() => {
    'protocol': protocol,
    'address': address,
    'tunnel_net': tunnelNet,
    'gateway': gateway,
    'dns': dns,
    'allowed_ips': allowedIps,
    'mtu': mtu,
    'keepalive': keepalive,
    'ipv6': ipv6,
  };
}

class NativeUnavailable {
  NativeUnavailable({
    required this.id,
    required this.profile,
    required this.profileLabel,
    required this.reason,
  });

  factory NativeUnavailable.fromJson(JsonReader r) => NativeUnavailable(
    id: r.string('id'),
    profile: r.string('profile'),
    profileLabel: r.string('profile_label'),
    reason: r.string('reason'),
  );

  final String id;
  final String profile;
  final String profileLabel;

  /// Незнакомая причина — показывается как «вход недоступен» с кодом причины.
  final String reason;

  Map<String, Object?> toJson() => {
    'id': id,
    'profile': profile,
    'profile_label': profileLabel,
    'reason': reason,
  };
}

class AppSettings {
  AppSettings({
    required this.lanBypass,
    required this.protocol,
    required this.routing,
  });

  factory AppSettings.fromJson(JsonReader r) => AppSettings(
    lanBypass: r.boolean('lan_bypass'),
    protocol: r.string('protocol'),
    routing: AppRouting.fromJson(r.object('routing')),
  );

  final bool lanBypass;
  final String protocol;
  final AppRouting routing;

  Map<String, Object?> toJson() => {
    'lan_bypass': lanBypass,
    'protocol': protocol,
    'routing': routing.toJson(),
  };
}

class AppRouting {
  AppRouting({
    required this.mode,
    required this.appsMode,
    required this.apps,
    this.hiddenApps,
    this.blockedApps,
    this.appKillSwitch,
    required this.tunExclude,
    required this.rules,
    required this.finalOutbound,
  });

  factory AppRouting.fromJson(JsonReader r) {
    final apps = r.object('apps');
    return AppRouting(
      mode: r.string('mode'),
      appsMode: apps.string('mode'),
      apps: apps.strings('list'),
      hiddenApps: apps.optStrings('hidden'),
      blockedApps: apps.optStrings('blocked'),
      appKillSwitch: apps.optBool('kill_switch'),
      tunExclude: r.strings('tun_exclude'),
      rules: r.list(
        'rules',
        (v, p) => AppRouteRule.fromJson(JsonReader.of(v, p)),
      ),
      finalOutbound: r.string('final'),
    );
  }

  /// all или selected.
  final String mode;

  /// all, bypass или only.
  final String appsMode;
  final List<String> apps;

  /// «Скрыть VPN от приложения» (`apps.hidden`, с 28.10.2026): приложения мимо VPN, которые исключает система; остальные
  /// приложения мимо VPN — «напрямую через Tayra» (в TUN, их ведёт ядро). null — панель старше, поля нет: все приложения
  /// мимо VPN исключает система, как раньше (ядро пишет `apps_hidden_missing` в журнал).
  final List<String>? hiddenApps;

  /// «Без интернета» (`apps.blocked`, с 26.10.2026); null — панель старше, поля нет (служба пишет это в журнал).
  final List<String>? blockedApps;

  /// Kill switch для приложений через VPN (`apps.kill_switch`); null — поля нет.
  final bool? appKillSwitch;
  final List<String> tunExclude;
  final List<AppRouteRule> rules;

  /// vpn или direct.
  final String finalOutbound;

  Map<String, Object?> toJson() => {
    'mode': mode,
    'apps': {
      'mode': appsMode,
      'list': apps,
      if (hiddenApps != null) 'hidden': hiddenApps,
      if (blockedApps != null) 'blocked': blockedApps,
      if (appKillSwitch != null) 'kill_switch': appKillSwitch,
    },
    'tun_exclude': tunExclude,
    'rules': [for (final r in rules) r.toJson()],
    'final': finalOutbound,
  };
}

class AppRouteRule {
  AppRouteRule({required this.outbound, this.ipCidr, this.domainSuffix});

  factory AppRouteRule.fromJson(JsonReader r) => AppRouteRule(
    outbound: r.string('outbound'),
    ipCidr: r.optStrings('ip_cidr'),
    domainSuffix: r.optStrings('domain_suffix'),
  );

  final String outbound;
  final List<String>? ipCidr;
  final List<String>? domainSuffix;

  Map<String, Object?> toJson() => {
    'outbound': outbound,
    if (ipCidr != null) 'ip_cidr': ipCidr,
    if (domainSuffix != null) 'domain_suffix': domainSuffix,
  };
}
