// Тонкий клиент API аккаунта Tayra /v1. Пути, тела и коды — OpenAPI VPN-system (internal/api/openapi/paths/*.yaml):
// вход (почта, 2FA, Telegram через мост кабинета и через бота), профиль и конфигурация клиента, подписка, пробный
// период и тарифы, одноразовая ссылка в кабинет, устройство приложения и повторная выдача его токена, места и выбор
// места, настройки устройства и аккаунта, сессии, удаление аккаунта, приглашения, журнал для поддержки и отчёты о
// блокировках, лента native-v1 с ETag, открытый ключ WireGuard/AmneziaWG приложения.
//
// Сессия приложения — `"session": "app"` (VPN-system docs/21: скользящий срок `SESSION_TTL_APP`, закрывается при
// удалении устройства `app`, которое она создала). Устаревшая сборка: 426 `client_update_required` на меняющих
// адресах и заголовок `Tayra-Client-Update` у ленты — оба доходят до [TayraApi.onClientUpdate].
//
// Адресов API и ссылок-подписок несколько ([EndpointPool], endpoints.dart): не ответил один — запрос уходит на
// следующий; ответ сервера с кодом ошибки — не повод перебирать.

import 'dart:async';
import 'dart:convert';
import 'dart:io' show IOException, TlsException;
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'account.dart';
import 'api_error.dart';
import 'billing.dart';
import 'checks.dart';
import 'client_update.dart';
import 'devices.dart';
import 'endpoints.dart';
import 'feed_parse.dart';
import 'json_reader.dart';
import 'native_config.dart';
import 'reports.dart';

/// Запасной путь API мимо VPN (docs/07-configuration.md, «API мимо VPN»): ни один адрес не ответил из-за сети, а VPN
/// поднят — те же адреса ещё раз через сеть телефона под туннелем ([client] приложения: Network.openConnection в
/// Kotlin). Порядок перебора адресов он не меняет: тот — про путь через туннель.
class DirectRoute {
  DirectRoute({required this.client, required this.active});

  /// Клиент, запросы которого идут мимо VPN. Сети без VPN нет — [NoDirectNetwork].
  final http.Client client;

  /// Путь применим сейчас: VPN поднят и путь включён в сборке (`TAYRA_API_DIRECT_FALLBACK`).
  final bool Function() active;
}

/// У [DirectRoute.client] нет сети мимо VPN: перебирать адреса этим путём бессмысленно.
class NoDirectNetwork extends http.ClientException {
  NoDirectNetwork(super.message, [super.uri]);
}

/// Ответ ленты: новая лента или «не изменилась» (304 по ETag).
sealed class FeedResult {}

class FeedNotModified extends FeedResult {}

class FeedUpdated extends FeedResult {
  FeedUpdated({
    required this.config,
    required this.body,
    required this.etag,
    required this.clientUpdate,
  });

  final NativeConfig config;

  /// Тело ответа как есть — для службы VPN (ядро разбирает его само, `Mobile.start`). Параметры серверов: в журнал не
  /// пишется.
  final Uint8List body;

  /// ETag для следующего запроса; null — сервер его не прислал (тогда следующий запрос — без If-None-Match, и это
  /// пишется в журнал вызывающим).
  final String? etag;

  /// Заголовок `Tayra-Client-Update` — минимальная сборка (versionCode); null — обновление не требуется.
  final int? clientUpdate;
}

class TayraApi {
  /// [endpoints] — адреса API (origin) по порядку перебора; [subEndpoints] — базовые адреса ссылок-подписок для ленты
  /// (null — лента только по своему `config_url`); [userAgent] — `TayraAndroid/<версия> (<сборка>)` ([userAgentFor]);
  /// [sessionToken] — текущий токен сессии или null; [onClientUpdate] — сборка ниже минимальной (426 или заголовок
  /// ленты): интерфейс показывает плашку обновления.
  TayraApi({
    required this.endpoints,
    this.subEndpoints,
    required this.userAgent,
    required http.Client httpClient,
    required this.timeout,
    this.sessionToken,
    this.onClientUpdate,
    this.direct,
  }) : _http = httpClient;

  /// User-Agent нашего клиента (VPN-system docs/18, `MIN_CLIENT_VERSIONS`): панель по нему узнаёт версию.
  static String userAgentFor({
    required String platform,
    required String version,
    required int build,
  }) => 'Tayra$platform/$version ($build)';

  /// Как выдать сессию входа: `app` — токен в теле, сессия нашего приложения.
  static const sessionMode = 'app';

  final EndpointPool endpoints;
  final EndpointPool? subEndpoints;
  final String userAgent;
  final Duration timeout;
  final String? Function()? sessionToken;
  void Function(ClientUpdate update)? onClientUpdate;

  /// Запасной путь мимо VPN ([DirectRoute]); null — его нет (тесты, сборки без моста).
  final DirectRoute? direct;
  final http.Client _http;

  // ---------- Вход ----------

  /// `POST /v1/auth/email/start` — письмо с кодом; ответ — токен запроса для [emailVerify].
  Future<String> emailStart(String email, {required String lang}) async {
    final r = await _json(
      'POST',
      '/v1/auth/email/start',
      body: {'email': email, 'lang': lang},
      expect: {202},
    );
    return r.string('request');
  }

  /// `POST /v1/auth/email/verify` — вход по коду.
  Future<SignInResult> emailVerify({
    required String email,
    required String request,
    required String code,
  }) async {
    final r = await _json(
      'POST',
      '/v1/auth/email/verify',
      body: {
        'email': email,
        'request': request,
        'code': code,
        'session': sessionMode,
      },
      expect: {200},
    );
    return _signIn(r);
  }

  /// `POST /v1/auth/2fa` — второй шаг входа.
  Future<Session> twoFactor({
    required String challenge,
    required String code,
  }) async {
    final r = await _json(
      'POST',
      '/v1/auth/2fa',
      body: {'challenge': challenge, 'code': code, 'session': sessionMode},
      expect: {200},
    );
    return _session(r);
  }

  /// `POST /v1/auth/telegram/widget` — вход по ответу Telegram, который вернул мост кабинета (App Link). Поля — как
  /// есть: по ним сервер проверяет подпись.
  Future<SignInResult> telegramWidget(Map<String, Object> fields) async {
    final r = await _json(
      'POST',
      '/v1/auth/telegram/widget',
      body: {...fields, 'session': sessionMode},
      expect: {200},
    );
    return _signIn(r);
  }

  /// `POST /v1/auth/google/start` — попытка входа через Google (VPN-system docs/05, «Вход через Google»): [challenge] —
  /// S256 от code_verifier приложения, [state] — state приложения (вернётся в App Link `/app-return/google`, а с
  /// [redirectUri] — на loopback приложения на компьютере: `http://127.0.0.1:<порт>/tayra-sign-in`, VPN-system docs/18,
  /// «Вход в приложение на компьютере»).
  Future<GoogleStart> googleStart({
    required String challenge,
    required String state,
    Uri? redirectUri,
  }) async => GoogleStart.fromJson(
    await _json(
      'POST',
      '/v1/auth/google/start',
      body: {
        'client': 'app',
        'code_challenge': challenge,
        'state': state,
        'redirect_uri': ?redirectUri?.toString(),
      },
      expect: {200},
    ),
  );

  /// `POST /v1/auth/telegram/app/start` — вход приложения на компьютере через Telegram-виджет кабинета с возвратом на
  /// loopback [redirectUri] (VPN-system docs/18): ответ — страница кабинета, которую приложение открывает в браузере.
  Future<TelegramAppStart> telegramAppStart({
    required String challenge,
    required String state,
    required Uri redirectUri,
  }) async => TelegramAppStart.fromJson(
    await _json(
      'POST',
      '/v1/auth/telegram/app/start',
      body: {
        'code_challenge': challenge,
        'state': state,
        'redirect_uri': redirectUri.toString(),
      },
      expect: {200},
    ),
  );

  /// `POST /v1/auth/telegram/app/finish` — код итога с loopback и code_verifier попытки: сессия приложения или второй
  /// шаг 2FA.
  Future<SignInResult> telegramAppFinish({
    required String code,
    required String verifier,
  }) async {
    final r = await _json(
      'POST',
      '/v1/auth/telegram/app/finish',
      body: {'code': code, 'code_verifier': verifier, 'session': sessionMode},
      expect: {200},
    );
    return _signIn(r);
  }

  /// `POST /v1/auth/google/finish` — код итога из App Link и code_verifier попытки: сессия приложения или второй шаг.
  Future<SignInResult> googleFinish({
    required String result,
    required String verifier,
  }) async {
    final r = await _json(
      'POST',
      '/v1/auth/google/finish',
      body: {
        'result': result,
        'code_verifier': verifier,
        'session': sessionMode,
      },
      expect: {200},
    );
    return _signIn(r);
  }

  /// `POST /v1/auth/telegram/bot-login/start` — вход с подтверждением в боте (запасной путь, когда
  /// oauth.telegram.org недоступен).
  Future<BotLogin> botLoginStart() async => BotLogin.fromJson(
    await _json(
      'POST',
      '/v1/auth/telegram/bot-login/start',
      body: const <String, Object?>{},
      expect: {200},
    ),
  );

  /// `POST /v1/auth/telegram/bot-login/poll` — не чаще раза в 2 секунды.
  Future<BotLoginPoll> botLoginPoll(String request) async {
    final r = await _json(
      'POST',
      '/v1/auth/telegram/bot-login/poll',
      body: {'request': request, 'session': sessionMode},
      expect: {200},
    );
    if (r.optBool('pending') == true) {
      return BotLoginPending(r.dateTime('expires_at'));
    }
    return BotLoginDone(_signIn(r));
  }

  /// `POST /v1/auth/logout`.
  Future<void> logout() async {
    await _send('POST', '/v1/auth/logout', expect: {204});
  }

  // ---------- Профиль и конфигурация ----------

  /// `GET /v1/config` — способы входа, минимальные версии, контакт поддержки, адрес кабинета, резервные адреса.
  Future<ClientConfig> config() async =>
      ClientConfig.fromJson(await _json('GET', '/v1/config', expect: {200}));

  /// `GET /v1/me`.
  Future<Me> me() async =>
      Me.fromJson(await _json('GET', '/v1/me', expect: {200}));

  /// `PATCH /v1/me` — язык аккаунта; `""` — сбросить выбор.
  Future<void> setLanguage(String lang) async {
    await _send('PATCH', '/v1/me', body: {'lang': lang}, expect: {204});
  }

  /// `POST /v1/me/handoff` — одноразовая ссылка входа в кабинет; [next] — путь кабинета после входа.
  Future<Handoff> handoff({String? next}) async => Handoff.fromJson(
    await _json('POST', '/v1/me/handoff', body: {'next': ?next}, expect: {200}),
  );

  /// `POST /v1/me/telegram/link` — ссылка на бота с кодом привязки Telegram.
  Future<TelegramLink> telegramLink() async => TelegramLink.fromJson(
    await _json('POST', '/v1/me/telegram/link', expect: {200}),
  );

  /// `POST /v1/me/google/link` — попытка привязки Google к аккаунту сессии (как [googleStart]; с [redirectUri] — возврат
  /// на loopback приложения на компьютере, VPN-system docs/18, «Вход в приложение на компьютере»).
  Future<GoogleStart> googleLinkStart({
    required String challenge,
    required String state,
    Uri? redirectUri,
  }) async => GoogleStart.fromJson(
    await _json(
      'POST',
      '/v1/me/google/link',
      body: {
        'client': 'app',
        'code_challenge': challenge,
        'state': state,
        'redirect_uri': ?redirectUri?.toString(),
      },
      expect: {200},
    ),
  );

  /// `POST /v1/me/google` — привязать Google по коду итога попытки [googleLinkStart].
  Future<GoogleLinkResult> googleLink({
    required String result,
    required String verifier,
  }) async => GoogleLinkResult.fromJson(
    await _json(
      'POST',
      '/v1/me/google',
      body: {'result': result, 'code_verifier': verifier},
      expect: {200},
    ),
  );

  /// `DELETE /v1/me/google` — отвязать Google (последний способ входа — 409 `last_sign_in_method`).
  Future<void> googleUnlink() async {
    await _send('DELETE', '/v1/me/google', expect: {204});
  }

  /// `GET /v1/me/settings?lang=`.
  Future<AccountSettings> accountSettings({required String lang}) async =>
      AccountSettings.fromJson(
        await _json(
          'GET',
          '/v1/me/settings',
          query: {'lang': lang},
          expect: {200},
        ),
      );

  /// `PATCH /v1/me/settings` — `{"notify.via_email": false}`.
  Future<AccountSettingsChange> updateAccountSettings(
    Map<String, Object?> values,
  ) async => AccountSettingsChange.fromJson(
    await _json('PATCH', '/v1/me/settings', body: values, expect: {200}),
  );

  /// `GET /v1/me/sessions`.
  Future<List<SessionInfo>> sessions() async => (await _json(
    'GET',
    '/v1/me/sessions',
    expect: {200},
  )).objects('sessions', SessionInfo.fromJson);

  /// `DELETE /v1/me/sessions/{id}` — закрыть другой вход (текущий — [logout]).
  Future<void> closeSession(int id) async {
    await _send('DELETE', '/v1/me/sessions/$id', expect: {204});
  }

  /// `POST /v1/me/sessions/close-others` — сколько закрыто.
  Future<int> closeOtherSessions() async => (await _json(
    'POST',
    '/v1/me/sessions/close-others',
    expect: {200},
  )).integer('closed');

  /// `GET /v1/me/deletion` — запланированное удаление или null.
  Future<SelfDeletion?> deletionStatus() async {
    final r = await _json('GET', '/v1/me/deletion', expect: {200});
    return r.has('deletion')
        ? SelfDeletion.fromJson(r.object('deletion'))
        : null;
  }

  /// `POST /v1/me/deletion/start` — чем подтвердить удаление.
  Future<DeletionStart> startDeletion({required String lang}) async =>
      DeletionStart.fromJson(
        await _json(
          'POST',
          '/v1/me/deletion/start',
          body: {'lang': lang},
          expect: {200},
        ),
      );

  /// `POST /v1/me/deletion` — код из письма или Telegram с [request] либо код 2FA (тогда [request] — null).
  Future<SelfDeletion> confirmDeletion({
    String? request,
    required String code,
  }) async => SelfDeletion.fromJson(
    await _json(
      'POST',
      '/v1/me/deletion',
      body: {'request': ?request, 'code': code},
      expect: {200},
    ),
  );

  /// `DELETE /v1/me/deletion` — отменить удаление.
  Future<SelfDeletion> cancelDeletion() async => SelfDeletion.fromJson(
    await _json('DELETE', '/v1/me/deletion', expect: {200}),
  );

  /// `GET /v1/me/referral`.
  Future<ReferralStatus> referral() async => ReferralStatus.fromJson(
    await _json('GET', '/v1/me/referral', expect: {200}),
  );

  /// `POST /v1/me/referral` — создать свой код (уже есть — прежний).
  Future<ReferralStatus> createReferralCode() async => ReferralStatus.fromJson(
    await _json('POST', '/v1/me/referral', expect: {200, 201}),
  );

  // ---------- Подписка ----------

  /// `GET /v1/subscription`; [deviceId] (`ANDROID_ID`) — заголовок `Tayra-Device-Id`: `trial` проверяет и устройство.
  Future<SubscriptionView> subscription({String? deviceId}) async =>
      SubscriptionView.fromJson(
        await _json(
          'GET',
          '/v1/subscription',
          headers: {'Tayra-Device-Id': ?deviceId},
          expect: {200},
        ),
      );

  /// `POST /v1/trial` — один пробный период на устройство ([deviceId]), аккаунт, почту и Telegram.
  Future<TrialStarted> startTrial({
    String? deviceId,
    required String lang,
  }) async => TrialStarted.fromJson(
    await _json(
      'POST',
      '/v1/trial',
      query: {'lang': lang},
      body: {'device_id': ?deviceId},
      expect: {201},
    ),
  );

  /// `GET /v1/plans`.
  Future<List<Plan>> plans() async => (await _json(
    'GET',
    '/v1/plans',
    expect: {200},
  )).objects('plans', Plan.fromJson);

  // ---------- Устройства и места ----------

  /// `GET /v1/devices`.
  Future<DeviceList> devices() async =>
      DeviceList.fromJson(await _json('GET', '/v1/devices', expect: {200}));

  /// `POST /v1/devices` с `type: app` — устройство этого телефона. [deviceId] (`ANDROID_ID`) — заголовок
  /// `Tayra-Device-Id`: было у аккаунта устройство этого телефона — панель возвращает его (200, `reused: true`, новый
  /// токен и ключи, место в лимите не тратится), иначе новое (201). null — как прежде, всегда новое.
  Future<AddedAppDevice> addAppDevice(String name, {String? deviceId}) async =>
      AddedAppDevice.fromJson(
        await _json(
          'POST',
          '/v1/devices',
          headers: {'Tayra-Device-Id': ?deviceId},
          body: {'name': name, 'type': Device.typeApp},
          expect: {200, 201},
        ),
      );

  /// `POST /v1/devices/{id}/install-mark` — отметка установки ([deviceId], заголовок `Tayra-Device-Id`) у своего
  /// устройства `app`: после входа через бота устройство упаковки уступает место прежнему устройству этого телефона
  /// ([InstallMark.reused]).
  Future<InstallMark> markInstall(int id, {required String deviceId}) async =>
      InstallMark.fromJson(
        await _json(
          'POST',
          '/v1/devices/$id/install-mark',
          headers: {'Tayra-Device-Id': deviceId},
          expect: {200},
        ),
      );

  /// `DELETE /v1/devices/{id}` — удалить устройство: оно перестаёт подключаться, место в лимите освобождается.
  Future<void> revokeDevice(int id) async {
    await _send('DELETE', '/v1/devices/$id', expect: {204});
  }

  /// `POST /v1/devices/{id}/app-token` — новый токен своего устройства `app` после переустановки: место в лимите не
  /// тратится, прежний токен сразу отвечает 404. [rotateKeys] — ещё и новые ключи прокси-протоколов.
  Future<AppTokenRotated> rotateAppToken(
    int id, {
    required bool rotateKeys,
  }) async => AppTokenRotated.fromJson(
    await _json(
      'POST',
      '/v1/devices/$id/app-token',
      body: {'rotate_keys': rotateKeys},
      expect: {200},
    ),
  );

  /// `PATCH /v1/devices/{id}` — переименовать.
  Future<void> renameDevice(int id, String name) async {
    await _send(
      'PATCH',
      '/v1/devices/$id',
      body: {'name': name},
      expect: {204},
    );
  }

  /// `GET /v1/servers` — страны и города в порядке ленты; заголовок `Place-Order` — в [Servers.placeOrderHeader].
  Future<Servers> servers() async {
    final res = await _send('GET', '/v1/servers', expect: {200});
    return _parse(
      res,
      'GET /v1/servers',
      (r) => Servers.fromJson(r, placeOrderHeader: res.headers['place-order']),
    );
  }

  /// `POST /v1/devices/exit` — место выхода устройств; [country] null — «Авто». Только платной подписке.
  Future<List<ExitChanged>> changeExit(
    List<int> deviceIds, {
    String? country,
    String? city,
  }) async => (await _json(
    'POST',
    '/v1/devices/exit',
    body: {'device_ids': deviceIds, 'country': ?country, 'city': ?city},
    expect: {200},
  )).objects('changed', ExitChanged.fromJson);

  /// `GET /v1/settings?lang=` — описание настроек устройств.
  Future<SettingSpecs> settingSpecs({required String lang}) async =>
      SettingSpecs.fromJson(
        await _json(
          'GET',
          '/v1/settings',
          query: {'lang': lang},
          expect: {200},
        ),
      );

  /// `PATCH /v1/devices/{id}/settings` — `{"lan_bypass": false, "protocol": "hysteria2"}`.
  Future<DeviceSettingsChange> updateDeviceSettings(
    int id,
    Map<String, Object?> values,
  ) async => DeviceSettingsChange.fromJson(
    await _json(
      'PATCH',
      '/v1/devices/$id/settings',
      body: values,
      expect: {200},
    ),
  );

  /// `PUT /v1/devices/{id}/wg-key` — открытый ключ WireGuard/AmneziaWG приложения ([wgProtocol] — `amneziawg` или
  /// `wireguard`, значения по умолчанию у панели нет). Приватный ключ панели не нужен и не передаётся.
  Future<AppWgKey> setAppWgKey(
    int id, {
    required String publicKey,
    required String wgProtocol,
  }) async => AppWgKey.fromJson(
    await _json(
      'PUT',
      '/v1/devices/$id/wg-key',
      body: {'public_key': publicKey, 'wg_protocol': wgProtocol},
      expect: {200},
    ),
  );

  // ---------- Отчёты ----------

  /// `POST /v1/devices/{id}/diagnostics` — журнал, уже вычищенный приложением.
  Future<DiagnosticsSaved> uploadDiagnostics(
    int deviceId, {
    required String log,
    required String clientVersion,
  }) async => DiagnosticsSaved.fromJson(
    await _json(
      'POST',
      '/v1/devices/$deviceId/diagnostics',
      body: {'log': log, 'client_version': clientVersion},
      expect: {201},
    ),
  );

  /// `POST /v1/devices/{id}/block-reports` — 201 записан, 200 уже был (`duplicate`).
  Future<SavedReport> sendBlockReport(int deviceId, BlockReport report) async =>
      SavedReport.fromJson(
        await _json(
          'POST',
          '/v1/devices/$deviceId/block-reports',
          body: report.toJson(),
          expect: {200, 201},
        ),
      );

  // ---------- Проверка подключения ----------
  // Только через туннель (tunnelOnly): ответ мимо VPN показал бы адрес сети телефона — ложную «утечку».

  /// `POST /v1/check/ip` — какой адрес видит панель и чья это нода; [seen] — адреса, которые в той же проверке увидели
  /// внешние сервисы (до 4).
  Future<CheckIpResult> checkIp(List<String> seen) async =>
      CheckIpResult.fromJson(
        await _json(
          'POST',
          '/v1/check/ip',
          body: {'seen': seen},
          expect: {200},
          tunnelOnly: true,
        ),
      );

  /// `POST /v1/check/dns` — имя проверки утечки DNS; зона не настроена — `dns_check_off`.
  Future<DnsProbe> startDnsCheck() async => DnsProbe.fromJson(
    await _json(
      'POST',
      '/v1/check/dns',
      body: const <String, Object?>{},
      expect: {200},
      tunnelOnly: true,
    ),
  );

  /// `GET /v1/check/dns/{token}?expect=…` — резолверы, спросившие имя; пусто — вопрос ещё не дошёл.
  Future<List<DnsResolverInfo>> dnsCheck(
    String token, {
    String? expect,
  }) async => (await _json(
    'GET',
    '/v1/check/dns/${Uri.encodeComponent(token)}',
    query: {'expect': ?expect},
    expect: {200},
    tunnelOnly: true,
  )).objects('resolvers', DnsResolverInfo.fromJson);

  // ---------- Лента ----------

  /// Лента native-v1 по адресу [configUrl] (`config_url` устройства) с `If-None-Match`. Адрес не ответил — та же лента
  /// (`/sub/<токен>`) на следующем базовом адресе подписок ([subEndpoints]); база самого [configUrl] — в конце списка.
  Future<FeedResult> fetchFeed(Uri configUrl, {String? etag}) async {
    final res = await _feedResponse(configUrl, etag);
    if (res.statusCode == 304) return FeedNotModified();
    if (res.statusCode != 200) throw _error(res);
    final update = res.headers['tayra-client-update'];
    final clientUpdate = update == null ? null : int.tryParse(update.trim());
    if (update != null && clientUpdate == null) {
      throw ApiException(
        code: ApiException.responseInvalid,
        status: 200,
        message: 'Tayra-Client-Update header is not a build number: "$update"',
      );
    }
    if (clientUpdate != null) {
      onClientUpdate?.call(
        ClientUpdate(
          minBuild: clientUpdate,
          source: ClientUpdateSource.feedHeader,
        ),
      );
    }
    try {
      // Большая лента разбирается вне изолята вызывающего (feed_parse.dart): в приложении это UI-изолят.
      final parsed = await parseNativeFeed(res.bodyBytes);
      return FeedUpdated(
        config: parsed.config,
        body: res.bodyBytes,
        etag: res.headers['etag'],
        clientUpdate: clientUpdate,
      );
    } on FormatException catch (e) {
      throw ApiException(
        code: ApiException.responseInvalid,
        status: 200,
        message: 'native-v1 feed: ${e.message}',
      );
    }
  }

  // ---------- Внутреннее ----------

  SignInResult _signIn(JsonReader r) {
    if (r.has('two_factor_required')) {
      return TwoFactorRequired(r.string('challenge'));
    }
    return SignedIn(_session(r));
  }

  Session _session(JsonReader r) {
    final token = r.optString('token');
    if (token == null) {
      throw ApiException(
        code: ApiException.responseInvalid,
        status: 200,
        message:
            'sign-in response has no token although session=$sessionMode was requested',
      );
    }
    return Session(
      token: token,
      userId: r.integer('user_id'),
      expiresAt: r.dateTime('expires_at'),
    );
  }

  Future<JsonReader> _json(
    String method,
    String path, {
    Map<String, String> query = const {},
    Map<String, String> headers = const {},
    Object? body,
    required Set<int> expect,
    bool tunnelOnly = false,
  }) async {
    final res = await _send(
      method,
      path,
      query: query,
      headers: headers,
      body: body,
      expect: expect,
      tunnelOnly: tunnelOnly,
    );
    return _parse(res, '$method $path', (r) => r);
  }

  /// Ответ 2xx в тип: не та форма — `response_invalid` с путём до поля.
  T _parse<T>(http.Response res, String what, T Function(JsonReader r) f) {
    try {
      return f(JsonReader.of(_decode(res), what));
    } on FormatException catch (e) {
      throw ApiException(
        code: ApiException.responseInvalid,
        status: res.statusCode,
        message: e.message,
      );
    }
  }

  Future<http.Response> _send(
    String method,
    String path, {
    Map<String, String> query = const {},
    Map<String, String> headers = const {},
    Object? body,
    required Set<int> expect,
    bool tunnelOnly = false,
  }) async {
    final order = endpoints.order();
    if (order.isEmpty) {
      throw ApiException(
        code: ApiException.network,
        message: '$method $path: no API address is configured',
      );
    }
    final encoded = body == null ? null : jsonEncode(body);
    final sent = {
      ...headers,
      if (body != null) 'Content-Type': 'application/json',
    };
    Uri urlOf(EndpointCandidate c) {
      final url = c.url.resolve(path);
      return query.isEmpty ? url : url.replace(queryParameters: query);
    }

    for (var i = 0; i < order.length; i++) {
      final c = order[i];
      final url = urlOf(c);
      try {
        final res = _gatewayChecked(
          method,
          url,
          await _raw(method, url, headers: sent, body: encoded),
        );
        endpoints.succeeded(c, failedBefore: i);
        if (!expect.contains(res.statusCode)) throw _error(res);
        return res;
      } on _Unreached catch (u) {
        final last = i + 1 == order.length;
        endpoints.failed(c, u.error.message, last: last);
        // POST без ответа сервер мог уже выполнить (новое устройство, пробный период): на другом адресе он не
        // повторяется, ошибка — вызывающему, а следующий запрос начнётся со следующего адреса. Отказ соединения и TLS
        // — запрос не ушёл, его можно повторить где угодно.
        if (u.timedOut && method == 'POST') {
          endpoints.skipAfterTimeout(c, order);
          throw u.error;
        }
        if (last) {
          endpoints.exhausted(order.length);
          // tunnelOnly — запрос «Проверки подключения»: мимо VPN он не повторяется (строка в журнале), ошибка — вызывающему.
          if (tunnelOnly) {
            endpoints.warn(
              '$method $path is tunnel-only: not retried over the direct network',
            );
          }
          final res = tunnelOnly
              ? null
              : await _sendDirect(method, path, order, urlOf, sent, encoded);
          if (res != null) {
            if (!expect.contains(res.statusCode)) throw _error(res);
            return res;
          }
          throw ApiException(
            code: ApiException.network,
            message:
                '${u.error.message} (none of ${order.length} API address(es) answered)',
          );
        }
      }
    }
    throw StateError('unreachable: the address loop always returns or throws');
  }

  /// Запасной путь мимо VPN ([direct]): те же адреса в том же порядке через сеть под туннелем. null — путь не
  /// применим (VPN не поднят, выключен в сборке) или и так ни один адрес не ответил: вызывающий отдаёт прежнюю ошибку
  /// `network`. Каждый шаг — строка в журнале (номер адреса и путь, без адреса). POST без ответа и здесь не повторяется.
  Future<http.Response?> _sendDirect(
    String method,
    String path,
    List<EndpointCandidate> order,
    Uri Function(EndpointCandidate) urlOf,
    Map<String, String> headers,
    String? body,
  ) async {
    final d = direct;
    if (d == null || !d.active()) return null;
    endpoints.warn('through the vpn none answered; trying the direct network');
    for (var i = 0; i < order.length; i++) {
      final c = order[i];
      final url = urlOf(c);
      try {
        final res = _gatewayChecked(
          method,
          url,
          await _raw(method, url, headers: headers, body: body, via: d.client),
        );
        endpoints.answeredDirect(c, '$method $path');
        return res;
      } on _Unreached catch (u) {
        if (u.noRoute) {
          endpoints.warn('direct network: ${u.error.message}: the error stays');
          return null;
        }
        final last = i + 1 == order.length;
        endpoints.warn(
          'direct network: ${c.label} did not answer (${u.error.message})'
          '${last ? '' : ': trying the next address'}',
        );
        if (u.timedOut && method == 'POST') throw u.error;
      }
    }
    endpoints.warn(
      'direct network: none of ${order.length} address(es) answered either: the error stays',
    );
    return null;
  }

  /// Лента по базовым адресам подписок: база [configUrl] — последней, если её нет среди полученных.
  Future<http.Response> _feedResponse(Uri configUrl, String? etag) async {
    final pool = subEndpoints;
    final split = feedPath(configUrl);
    if (pool == null || split == null) {
      if (pool != null) {
        pool.warn(
          'the feed address has no /sub/ path: fetched only at its own address',
        );
      }
      try {
        return await _raw(
          'GET',
          configUrl,
          headers: {'If-None-Match': ?etag},
          auth: false,
        );
      } on _Unreached catch (u) {
        throw u.error;
      }
    }
    final (base, rest) = split;
    final order = pool.order(extra: [base]);
    for (var i = 0; i < order.length; i++) {
      final c = order[i];
      try {
        final feedUrl = feedOn(c.url, rest, configUrl);
        final res = _gatewayChecked(
          'GET',
          feedUrl,
          await _raw(
            'GET',
            feedUrl,
            headers: {'If-None-Match': ?etag},
            auth: false,
          ),
        );
        pool.succeeded(c, failedBefore: i);
        return res;
      } on _Unreached catch (u) {
        final last = i + 1 == order.length;
        pool.failed(c, u.error.message, last: last);
        if (last) {
          pool.exhausted(order.length);
          throw ApiException(
            code: ApiException.network,
            message:
                '${u.error.message} (none of ${order.length} subscription address(es) answered)',
          );
        }
      }
    }
    throw StateError('unreachable: the address loop always returns or throws');
  }

  /// Адрес ленты `<база>/sub/<токен>?…` → база и путь от `/sub/`; другой формы — null (тогда лента только по нему).
  static (Uri, String)? feedPath(Uri configUrl) {
    final i = configUrl.path.lastIndexOf('/sub/');
    if (i < 0) return null;
    return (
      EndpointPool.normalize(
        configUrl.replace(path: configUrl.path.substring(0, i)),
      ),
      configUrl.path.substring(i),
    );
  }

  /// Та же лента на базе [base]: путь от `/sub/` и запрос [configUrl] (`format`) — как есть.
  static Uri feedOn(Uri base, String rest, Uri configUrl) => base.replace(
    path: '${base.path}$rest',
    query: configUrl.hasQuery ? configUrl.query : null,
  );

  /// Один запрос на один адрес. Не дошёл (тайм-аут, отказ соединения, TLS) — [_Unreached] с кодом `network`.
  Future<http.Response> _raw(
    String method,
    Uri url, {
    Map<String, String> headers = const {},
    String? body,
    bool auth = true,
    http.Client? via,
  }) async {
    final req = http.Request(method, url)
      ..headers.addAll(headers)
      ..headers['User-Agent'] = userAgent
      ..headers['Accept'] = 'application/json';
    final token = auth ? sessionToken?.call() : null;
    if (token != null) req.headers['Authorization'] = 'Bearer $token';
    if (body != null) req.body = body;
    try {
      return await http.Response.fromStream(
        await (via ?? _http).send(req).timeout(timeout),
      );
    } on TimeoutException {
      throw _Unreached(
        ApiException(
          code: ApiException.network,
          message: '$method ${url.path}: no response in $timeout',
        ),
        timedOut: true,
      );
    } on http.ClientException catch (e) {
      throw _Unreached(
        ApiException(
          code: ApiException.network,
          message: '$method ${url.path}: ${e.message}',
        ),
        noRoute: e is NoDirectNetwork,
      );
    } on TlsException catch (e) {
      // Пакет http не заворачивает ошибки TLS (HandshakeException) в ClientException: подмена сертификата или обрыв
      // рукопожатия DPI — это тоже «адрес не ответил».
      throw _Unreached(
        ApiException(
          code: ApiException.network,
          message: '$method ${url.path}: TLS: ${e.message}',
        ),
      );
    } on IOException catch (e) {
      throw _Unreached(
        ApiException(
          code: ApiException.network,
          message: '$method ${url.path}: ${e.runtimeType}',
        ),
      );
    }
  }

  /// Тело JSON всегда UTF-8 (RFC 8259), что бы ни было в Content-Type: без charset пакет http прочёл бы его как
  /// Latin-1 и испортил бы кириллицу. Неверный UTF-8 — FormatException, её разбирают вызывающие.
  static Object? _decode(http.Response res) =>
      jsonDecode(utf8.decode(res.bodyBytes));

  /// Ответ-ошибка: тело `{"error", "code", "params"}` — код сервера; иначе — клиентский код по статусу. 426
  /// `client_update_required` ещё и сообщается [onClientUpdate] (с `download_url`).
  ApiException _error(http.Response res) {
    final retry = int.tryParse(res.headers['retry-after']?.trim() ?? '');
    final retryAfter = retry == null ? null : Duration(seconds: retry);
    try {
      final r = JsonReader.of(_decode(res), 'error');
      final code = r.optString('code');
      final error = r.optString('error');
      if (code != null && error != null) {
        final params = r.optObject('params')?.raw ?? const <String, Object?>{};
        final e = ApiException(
          code: code,
          message: error,
          status: res.statusCode,
          params: params,
          body: r.raw,
          retryAfter: retryAfter,
          fromServer: true,
        );
        if (code == ApiException.clientUpdateRequired) _reportRefusal(e);
        return e;
      }
    } on FormatException {
      // Тело не JSON (прокси, текст ленты 404): ниже — клиентский код по статусу.
    }
    return ApiException(
      code: ApiException.codeForStatus(res.statusCode),
      status: res.statusCode,
      message: 'HTTP ${res.statusCode} without an error body',
      retryAfter: retryAfter,
    );
  }

  /// 426 — плашке обновления. Без `min_version` плашку не построить: сама ошибка всё равно дойдёт до экрана с текстом и
  /// кодом (а `download_url` — из тела, если есть).
  void _reportRefusal(ApiException e) {
    final min = e.params['min_version'];
    if (min is! int) return;
    final url = e.body['download_url'];
    onClientUpdate?.call(
      ClientUpdate(
        minBuild: min,
        source: ClientUpdateSource.refused,
        downloadUrl: url is String ? Uri.tryParse(url) : null,
      ),
    );
  }
}

/// Запрос не дошёл до адреса: [error] — то, что получит вызывающий, если адресов больше нет.
/// Ответ шлюза вместо панели (502, 503, 504 без JSON-ошибки панели с `code`: прокси или CDN перед ней не достал
/// панель) — адрес «не ответил», как при обрыве: следующий адрес (docs/07, «Резервные адреса»). Ответ самой панели с
/// кодом (`maintenance`, `rate_limited` 429 и любой другой статус) — это ответ, перебора нет. Запрос мог дойти до панели
/// (502, 504), поэтому для POST — как тайм-аут: на другом адресе он не повторяется.
http.Response _gatewayChecked(String method, Uri url, http.Response res) {
  const gateway = {502, 503, 504};
  if (!gateway.contains(res.statusCode)) return res;
  try {
    final body = jsonDecode(utf8.decode(res.bodyBytes));
    if (body is Map && body['code'] is String) return res;
  } on FormatException {
    // Не JSON (страница прокси) — ответ шлюза.
  }
  throw _Unreached(
    ApiException(
      code: ApiException.codeForStatus(res.statusCode),
      status: res.statusCode,
      message:
          '$method ${url.path}: gateway HTTP ${res.statusCode} without a panel answer',
    ),
    timedOut: true,
  );
}

class _Unreached implements Exception {
  _Unreached(this.error, {this.timedOut = false, this.noRoute = false});

  final ApiException error;
  final bool timedOut;

  /// Пути нет вовсе ([NoDirectNetwork]): другие адреса тем же путём не перебираются.
  final bool noRoute;
}
