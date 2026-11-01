// Ответы «Проверки подключения» (VPN-system: internal/api/leak_check.go, OpenAPI paths/reports.yaml, docs/19,
// «Проверка подключения»): какой адрес видит панель и чья это нода, имя проверки DNS и резолверы, которые его спросили.
// Адрес ноды приложение не показывает и в журнал не пишет; свой адрес пользователь видит, но в журнал он тоже не идёт.

import 'json_reader.dart';

/// Нода, адрес которой видит панель: страна и город (без адреса).
class CheckNodePlace {
  CheckNodePlace({
    required this.country,
    required this.city,
    required this.cityLocal,
  });

  factory CheckNodePlace.fromJson(JsonReader r) => CheckNodePlace(
    country: r.string('country'),
    city: r.string('city'),
    cityLocal: r.stringMap('city_local'),
  );

  final String country;

  /// Пусто — город у ноды не указан.
  final String city;
  final Map<String, String> cityLocal;

  /// Город на языке [lang]; перевода нет — английское название (VPN-system docs/02, «Город ноды»).
  String cityFor(String lang) => cityLocal[lang] ?? city;
}

/// Адрес внешнего сервиса из той же проверки и его сверка с нодой запроса.
class CheckIpSeen {
  CheckIpSeen({required this.ip, required this.family, required this.sameNode});

  factory CheckIpSeen.fromJson(JsonReader r) => CheckIpSeen(
    ip: r.string('ip'),
    family: r.integer('family'),
    sameNode: r.boolean('same_node'),
  );

  final String ip;
  final int family;

  /// Адрес той же ноды, через которую пришёл запрос к панели.
  final bool sameNode;
}

/// `POST /v1/check/ip`.
class CheckIpResult {
  CheckIpResult({
    required this.ip,
    required this.family,
    required this.country,
    required this.node,
    required this.seen,
  });

  factory CheckIpResult.fromJson(JsonReader r) => CheckIpResult(
    ip: r.string('ip'),
    family: r.integer('family'),
    country: r.optString('country'),
    node: r.has('node') ? CheckNodePlace.fromJson(r.object('node')) : null,
    seen: r.list('seen', (v, p) => CheckIpSeen.fromJson(JsonReader.of(v, p))),
  );

  /// Адрес, с которого панель видит запрос. Не показывается, если это адрес ноды ([node] не null).
  final String ip;
  final int family;

  /// Страна адреса по Cloudflare; null — неизвестна.
  final String? country;

  /// Нода, чей это адрес; null — адрес не наш.
  final CheckNodePlace? node;
  final List<CheckIpSeen> seen;
}

/// `POST /v1/check/dns`: имя для системного резолвера телефона.
class DnsProbe {
  DnsProbe({required this.name, required this.expiresAt});

  factory DnsProbe.fromJson(JsonReader r) =>
      DnsProbe(name: r.string('name'), expiresAt: r.dateTime('expires_at'));

  /// «<метка>.<зона>».
  final String name;
  final DateTime expiresAt;

  /// Метка имени — путь `GET /v1/check/dns/{token}`.
  String get token => name.split('.').first;
}

/// Резолвер, спросивший имя проверки (без адреса).
class DnsResolverInfo {
  DnsResolverInfo({
    required this.family,
    required this.viaNode,
    required this.asn,
    required this.operator,
    required this.country,
    required this.expected,
  });

  factory DnsResolverInfo.fromJson(JsonReader r) => DnsResolverInfo(
    family: r.integer('family'),
    viaNode: r.boolean('via_node'),
    asn: r.optInt('asn'),
    operator: r.optString('operator'),
    country: r.optString('country'),
    expected: r.optBool('expected'),
  );

  final int family;

  /// Адрес нашей ноды.
  final bool viaNode;

  /// Сеть (AS) по базе ASN панели; null — базы нет или адреса в ней нет.
  final int? asn;
  final String? operator;
  final String? country;

  /// Та же сеть, что у резолвера VPN (`expect`); null — сравнить нечем.
  final bool? expected;
}
