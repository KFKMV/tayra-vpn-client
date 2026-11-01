import 'dart:typed_data';

import '../log.dart';
import 'release_list.dart';

/// Параметры обновлений из сборки (`--dart-define`, docs/07-configuration.md, «Обновления»).
class UpdateConfig {
  UpdateConfig({
    required this.keys,
    required this.mirror,
    this.idleTimeout = const Duration(seconds: defaultIdleSeconds),
  });

  /// Простой загрузки APK по умолчанию (`UPDATE_DOWNLOAD_IDLE_SECONDS`): нет ни одного байта 30 с — источник
  /// считается зависшим, загрузка идёт со следующего (с докачкой). Медленная, но идущая загрузка так не обрывается.
  static const defaultIdleSeconds = 30;

  /// Путь копии обновлений на панели (VPN-system docs/18, «Копия обновлений Android на панели»): `<адрес панели>/dl` +
  /// путь на `dl.tayravpn.com`.
  static const panelPrefix = '/dl';

  /// Основной адрес списка версий: домен загрузок (Cloudflare R2, VPN-system docs/16). В коде, а не параметром: тот же
  /// домен разрешён для APK в самом списке (`release.DownloadOrigin`).
  static final primaryList = Uri.parse(
    '$releaseDownloadOrigin/android/versions.json',
  );

  /// Открытые ключи списка (`RELEASE_LIST_PUBKEYS`); пусто — проверка обновлений выключена в этой сборке.
  final List<Uint8List> keys;

  /// Резервное хранилище (`RELEASE_MIRROR_URL`): копия `dl.tayravpn.com` по тем же путям — список
  /// `<адрес>/android/versions.json`, APK — `<адрес>` + путь из списка. null — не задано (значения по умолчанию нет:
  /// резервный адрес в репозиторий не пишется).
  final Uri? mirror;

  /// Нет байтов дольше этого — загрузка APK с источника прерывается, следующий источник (`UPDATE_DOWNLOAD_IDLE_SECONDS`).
  final Duration idleTimeout;

  bool get enabled => keys.isNotEmpty;

  /// Список версий в копии на панели [origin]: `<адрес панели>/dl/android/versions.json`.
  static Uri panelList(Uri origin) =>
      origin.replace(path: '$panelPrefix${primaryList.path}');

  /// Тот же файл в копии на панели [origin]: `<адрес панели>/dl` + путь из адреса `dl.tayravpn.com`.
  static Uri panelFileOf(Uri origin, Uri url) =>
      origin.replace(path: '$panelPrefix${url.path}');

  /// Список версий на резервном хранилище.
  Uri? get mirrorList => mirror?.resolve('android/versions.json');

  /// Тот же файл на резервном хранилище: путь из адреса `dl.tayravpn.com`.
  Uri? mirrorOf(Uri url) => mirror?.resolve(url.path.replaceFirst('/', ''));

  factory UpdateConfig.fromEnvironment(AppLog log) {
    const keys = String.fromEnvironment('RELEASE_LIST_PUBKEYS');
    const mirror = String.fromEnvironment('RELEASE_MIRROR_URL');
    const idle = String.fromEnvironment('UPDATE_DOWNLOAD_IDLE_SECONDS');
    return UpdateConfig.parse(
      pubkeys: keys,
      mirror: mirror,
      idleSeconds: idle,
      log: log,
    );
  }

  /// Неверный ключ или адрес — [FormatException] (экран «could not start», как у остальных параметров). Строка в
  /// журнале — ключи по `key_id` (открытые, не секрет), резервное хранилище — только «задано» или нет.
  factory UpdateConfig.parse({
    required String pubkeys,
    required String mirror,
    String idleSeconds = '',
    required AppLog log,
  }) {
    final keys = [
      for (final s in pubkeys.split(','))
        if (s.trim().isNotEmpty) parseReleasePublicKey(s),
    ];
    Uri? m;
    if (mirror.trim().isNotEmpty) {
      final u = Uri.tryParse(mirror.trim());
      if (u == null ||
          u.scheme != 'https' ||
          u.host.isEmpty ||
          u.hasQuery ||
          u.hasFragment) {
        // Адрес в тексте ошибки не пишется: резервный домен не публикуется.
        throw const FormatException(
          'RELEASE_MIRROR_URL must be an https address without a query',
        );
      }
      m = u.path.endsWith('/') ? u : u.replace(path: '${u.path}/');
    }
    // Пусто — значение по умолчанию (в строке журнала ниже — «(default)»), неверное — ошибка запуска.
    final idle = idleSeconds.isEmpty
        ? defaultIdleSeconds
        : int.tryParse(idleSeconds);
    if (idle == null || idle < 5 || idle > 600) {
      throw FormatException(
        'UPDATE_DOWNLOAD_IDLE_SECONDS must be 5..600, got "$idleSeconds"',
      );
    }
    if (keys.isEmpty) {
      log.warn(
        'update config: updates are off in this build (RELEASE_LIST_PUBKEYS not set): '
        'the version list is not checked',
      );
    } else {
      log.info(
        'update config: list=${primaryList.origin}${primaryList.path} '
        'keys=${keys.map(releaseKeyId).join(',')} '
        'mirror=${m == null ? 'not set (RELEASE_MIRROR_URL)' : 'set'} '
        'panel_copy=/dl/android/ on the panel addresses '
        'download_idle=${idle}s${idleSeconds.isEmpty ? ' (default)' : ''}',
      );
    }
    return UpdateConfig(
      keys: keys,
      mirror: m,
      idleTimeout: Duration(seconds: idle),
    );
  }
}
