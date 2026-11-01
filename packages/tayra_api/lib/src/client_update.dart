// Требование обновить приложение (VPN-system docs/21, «Версии и контракт»; план #91, S2): сборка ниже минимальной
// своей платформы (`MIN_CLIENT_VERSIONS`). Меняющие адреса аккаунта отвечают 426 `client_update_required`, лента и
// чтение — как обычно, лента — с заголовком `Tayra-Client-Update`. VPN при этом продолжает работать: интерфейс
// показывает плашку «Обновите приложение», а не отказывает.

/// Откуда клиент узнал, что нужно обновиться.
enum ClientUpdateSource {
  /// Ответ 426 `client_update_required` на меняющий запрос (с `download_url`).
  refused,

  /// Заголовок `Tayra-Client-Update` у ленты native-v1.
  feedHeader,

  /// `min_client_versions.android` в `GET /v1/config` выше этой сборки.
  config,
}

class ClientUpdate {
  ClientUpdate({
    required this.minBuild,
    required this.source,
    this.downloadUrl,
  });

  /// Минимальная сборка (versionCode у Android).
  final int minBuild;
  final ClientUpdateSource source;

  /// Где скачать новую сборку (`download_url` у 426); null — сервер не прислал (тогда — страница загрузки сайта).
  final Uri? downloadUrl;

  @override
  String toString() => 'ClientUpdate(min $minBuild, ${source.name})';
}
