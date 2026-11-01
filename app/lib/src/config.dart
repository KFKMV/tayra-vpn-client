import 'log.dart';
import 'version.dart';

/// Параметры сборки (`--dart-define`). Значения по умолчанию — явные и пишутся в журнал при запуске
/// (docs/07-configuration.md).
class AppConfig {
  AppConfig({
    required this.apiUrls,
    required this.requestTimeout,
    required this.primaryRetry,
    required this.botUsername,
    required this.directFallback,
  });

  /// Origin API аккаунта по умолчанию (`TAYRA_API_URL`): основной адрес панели, VPN-system docs/02.
  static const defaultApiUrl = 'https://app.tayravpn.net';

  /// Ожидание ответа API по умолчанию (`TAYRA_API_TIMEOUT_SECONDS`).
  static const defaultTimeoutSeconds = 20;

  /// Через сколько минут после перехода на резервный адрес снова пробовать основной
  /// (`TAYRA_API_PRIMARY_RETRY_MINUTES`): 10 — основной возвращается быстро, но не каждый запрос ждёт его тайм-аута.
  static const defaultPrimaryRetryMinutes = 10;

  /// Имя Telegram-бота Tayra по умолчанию (`TAYRA_BOT_USERNAME`, без «@»): вход через бота без доступа к панели
  /// (sign_in_screen.dart) открывает `t.me/<бот>?start=app_<ключ>`, когда `GET /v1/config` недоступен, — поэтому имя
  /// берётся из сборки, а не с панели. Бот публичный (VPN-system docs/17).
  static const defaultBotUsername = 'tayravpnbot';

  /// Запасной путь API мимо VPN по умолчанию (`TAYRA_API_DIRECT_FALLBACK`): включён. Запрос интерфейса к API или к
  /// списку версий через туннель не дошёл ни до одного адреса — те же адреса ещё раз через сеть телефона под туннелем
  /// (docs/07, «API мимо VPN»). Так делает и служба для ленты; выключают сборкой — для проверки пути через туннель.
  static const defaultDirectFallback = true;

  /// Имя бота Telegram: 5–32 знака, латиница, цифры и «_», начинается с буквы (правила Telegram).
  static final _botUsernameRe = RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$');

  /// Адреса API, зашитые в сборку, по порядку перебора (основной первым): `TAYRA_API_URLS`, а без него — один
  /// `TAYRA_API_URL`. К ним добавляются адреса из `GET /v1/config` (`EndpointPool`, docs/07, «Резервные адреса»).
  final List<Uri> apiUrls;
  final Duration requestTimeout;
  final Duration primaryRetry;

  /// Бот для входа без доступа к панели (`TAYRA_BOT_USERNAME`).
  final String botUsername;

  /// Запасной путь API и списка версий мимо VPN (`TAYRA_API_DIRECT_FALLBACK`, [defaultDirectFallback]).
  final bool directFallback;

  /// Основной адрес сборки: кабинет до ответа `GET /v1/config` и хост App Links.
  Uri get apiUrl => apiUrls.first;

  /// Читает `--dart-define`; пустое значение — значение по умолчанию со строкой в журнале, неверное — ошибка
  /// запуска ([FormatException]) с именем параметра.
  factory AppConfig.fromEnvironment(AppLog log) {
    const rawUrl = String.fromEnvironment('TAYRA_API_URL');
    const rawUrls = String.fromEnvironment('TAYRA_API_URLS');
    const rawTimeout = String.fromEnvironment('TAYRA_API_TIMEOUT_SECONDS');
    const rawRetry = String.fromEnvironment('TAYRA_API_PRIMARY_RETRY_MINUTES');
    const rawBot = String.fromEnvironment('TAYRA_BOT_USERNAME');
    const rawDirect = String.fromEnvironment('TAYRA_API_DIRECT_FALLBACK');
    return AppConfig.parse(
      apiUrl: rawUrl,
      apiUrls: rawUrls,
      timeoutSeconds: rawTimeout,
      primaryRetryMinutes: rawRetry,
      botUsername: rawBot,
      directFallback: rawDirect,
      log: log,
    );
  }

  factory AppConfig.parse({
    required String apiUrl,
    String apiUrls = '',
    required String timeoutSeconds,
    String primaryRetryMinutes = '',
    String botUsername = '',
    String directFallback = '',
    required AppLog log,
  }) {
    final List<Uri> urls;
    final String urlsNote;
    if (apiUrls.trim().isEmpty) {
      // Без TAYRA_API_URLS в сборке один адрес — TAYRA_API_URL (или его значение по умолчанию); резервные придут из
      // GET /v1/config. Это видно строкой ниже: api_urls=1 (TAYRA_API_URLS not set).
      urls = [
        _origin('TAYRA_API_URL', apiUrl.isEmpty ? defaultApiUrl : apiUrl),
      ];
      urlsNote = ' (TAYRA_API_URLS not set: TAYRA_API_URL only)';
    } else {
      urls = [
        for (final s in apiUrls.split(','))
          if (s.trim().isNotEmpty) _origin('TAYRA_API_URLS', s.trim()),
      ];
      if (urls.toSet().length != urls.length) {
        throw const FormatException('TAYRA_API_URLS has a repeated address');
      }
      if (apiUrl.isNotEmpty && _origin('TAYRA_API_URL', apiUrl) != urls.first) {
        throw const FormatException(
          'TAYRA_API_URL and the first of TAYRA_API_URLS differ: set one of them',
        );
      }
      urlsNote = '';
    }
    final seconds = timeoutSeconds.isEmpty
        ? defaultTimeoutSeconds
        : int.tryParse(timeoutSeconds);
    if (seconds == null || seconds < 1 || seconds > 120) {
      throw FormatException(
        'TAYRA_API_TIMEOUT_SECONDS must be 1..120, got "$timeoutSeconds"',
      );
    }
    final retry = primaryRetryMinutes.isEmpty
        ? defaultPrimaryRetryMinutes
        : int.tryParse(primaryRetryMinutes);
    if (retry == null || retry < 1 || retry > 1440) {
      throw FormatException(
        'TAYRA_API_PRIMARY_RETRY_MINUTES must be 1..1440, got "$primaryRetryMinutes"',
      );
    }
    final bot = botUsername.isEmpty
        ? defaultBotUsername
        : botUsername.replaceFirst(RegExp(r'^@'), '');
    if (!_botUsernameRe.hasMatch(bot)) {
      throw FormatException(
        'TAYRA_BOT_USERNAME must be a Telegram bot name (5-32 Latin letters, digits and _), got "$botUsername"',
      );
    }
    final bool direct;
    switch (directFallback.trim()) {
      case '':
        direct = defaultDirectFallback;
      case 'on':
        direct = true;
      case 'off':
        direct = false;
      default:
        throw FormatException(
          'TAYRA_API_DIRECT_FALLBACK must be on or off, got "$directFallback"',
        );
    }
    // Основной адрес — в журнал (он и так в манифесте App Links); резервные — только числом: журнал выгружается в
    // поддержку, а резервный домен не публикуется (docs/07, «Резервные адреса»).
    log.info(
      'app config: version=$appVersionName ($appVersionCode) '
      'api_url=${urls.first.origin}${apiUrl.isEmpty && apiUrls.trim().isEmpty ? ' (default)' : ''} '
      'api_urls=${urls.length}$urlsNote '
      'api_timeout=${seconds}s${timeoutSeconds.isEmpty ? ' (default)' : ''} '
      'api_primary_retry=${retry}min${primaryRetryMinutes.isEmpty ? ' (default)' : ''} '
      'bot=@$bot${botUsername.isEmpty ? ' (default)' : ''} '
      'api_direct_fallback=${direct ? 'on' : 'off'}${directFallback.trim().isEmpty ? ' (default)' : ''}',
    );
    return AppConfig(
      apiUrls: urls,
      requestTimeout: Duration(seconds: seconds),
      primaryRetry: Duration(minutes: retry),
      botUsername: bot,
      directFallback: direct,
    );
  }

  static Uri _origin(String name, String url) {
    final uri = Uri.tryParse(url);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.path.isNotEmpty && uri.path != '/')) {
      // Адрес в тексте ошибки — только для TAYRA_API_URL: резервные из TAYRA_API_URLS не публикуются.
      throw FormatException(
        name == 'TAYRA_API_URL'
            ? '$name must be an https origin, got "$url"'
            : '$name must list https origins separated by commas',
      );
    }
    return Uri.parse(uri.origin);
  }
}
