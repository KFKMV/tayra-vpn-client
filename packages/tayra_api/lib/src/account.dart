// Типы входа и аккаунта — схемы OpenAPI VPN-system (internal/api/openapi/account-v1.yaml: Session, TwoFactorChallenge,
// BotLoginStart, Me, ClientConfig, AccountSettings, SessionInfo, DeletionStart, SelfDeletion, ReferralStatus, Handoff,
// TelegramLink). Незнакомые поля пропускаются; незнакомые значения строк (причины, способы входа) сохраняются как есть —
// интерфейс показывает их «недоступно» и пишет в журнал.

import 'json_reader.dart';

/// Сессия входа (`Session`). Приложение входит с `"session": "app"`: токен в теле, скользящий срок `SESSION_TTL_APP`.
class Session {
  Session({required this.token, required this.userId, required this.expiresAt});

  final String token;
  final int userId;
  final DateTime expiresAt;

  @override
  String toString() => 'Session(user $userId, until $expiresAt)';
}

/// Итог шага входа: сессия или второй шаг 2FA.
sealed class SignInResult {}

class SignedIn extends SignInResult {
  SignedIn(this.session);
  final Session session;
}

class TwoFactorRequired extends SignInResult {
  TwoFactorRequired(this.challenge);
  final String challenge;
}

/// Запрос входа через бота (`BotLoginStart`): запасной путь, когда `oauth.telegram.org` недоступен.
class BotLogin {
  BotLogin({required this.request, required this.url, required this.expiresAt});

  factory BotLogin.fromJson(JsonReader r) => BotLogin(
    request: r.string('request'),
    url: Uri.parse(r.string('url')),
    expiresAt: r.dateTime('expires_at'),
  );

  /// Секрет опроса — только у клиента, в журнал не пишется.
  final String request;

  /// `https://t.me/<бот>?start=login_<код>`.
  final Uri url;
  final DateTime expiresAt;

  @override
  String toString() => 'BotLogin(until $expiresAt)';
}

/// Ответ опроса входа через бота: ждать или итог входа.
sealed class BotLoginPoll {}

class BotLoginPending extends BotLoginPoll {
  BotLoginPending(this.expiresAt);
  final DateTime expiresAt;
}

class BotLoginDone extends BotLoginPoll {
  BotLoginDone(this.result);
  final SignInResult result;
}

/// Запрос журнала оператором поддержки (`Me.diagnostics_request`).
class DiagnosticsRequest {
  DiagnosticsRequest({required this.requestedAt, required this.expiresAt});

  factory DiagnosticsRequest.fromJson(JsonReader r) => DiagnosticsRequest(
    requestedAt: r.dateTime('requested_at'),
    expiresAt: r.dateTime('expires_at'),
  );

  final DateTime requestedAt;
  final DateTime expiresAt;
}

/// Свой профиль (`GET /v1/me`).
class Me {
  Me({
    required this.id,
    required this.email,
    required this.telegramId,
    required this.telegramUsername,
    required this.lang,
    required this.twoFactorEnabled,
    required this.vpnBlocked,
    required this.diagnosticsRequest,
    this.googleLinked = false,
    this.googleEmail,
  });

  /// `google` — привязанный аккаунт Google (`{email}`) или null; у панели старше 28.10.2026 поля нет — Google не привязан
  /// (входа через Google там тоже нет).
  factory Me.fromJson(JsonReader r) => Me(
    id: r.integer('id'),
    email: r.optString('email'),
    telegramId: r.optInt('telegram_id'),
    telegramUsername: r.optString('telegram_username'),
    lang: r.optString('lang'),
    twoFactorEnabled: r.boolean('two_factor_enabled'),
    vpnBlocked: r.boolean('vpn_blocked'),
    diagnosticsRequest: r.has('diagnostics_request')
        ? DiagnosticsRequest.fromJson(r.object('diagnostics_request'))
        : null,
    googleLinked: r.has('google'),
    googleEmail: r.has('google') ? r.object('google').optString('email') : null,
  );

  final int id;
  final String? email;
  final int? telegramId;
  final String? telegramUsername;

  /// Выбранный язык интерфейса; null — пользователь не выбирал.
  final String? lang;
  final bool twoFactorEnabled;
  final bool vpnBlocked;
  final DiagnosticsRequest? diagnosticsRequest;

  bool get telegramLinked => telegramId != null;

  /// Привязан аккаунт Google.
  final bool googleLinked;

  /// Почта привязанного аккаунта Google, если Google её подтвердил; null — нет (или Google не привязан).
  final String? googleEmail;

  @override
  String toString() => 'Me($id)';
}

/// Доступен ли способ входа (`SignInMethod`, `TelegramSignIn`).
class SignInMethodState {
  SignInMethodState({
    required this.available,
    required this.reason,
    this.botId,
  });

  factory SignInMethodState.fromJson(JsonReader r) => SignInMethodState(
    available: r.boolean('available'),
    reason: r.optString('reason'),
    botId: r.optInt('bot_id'),
  );

  final bool available;

  /// `not_configured`, `other_origin` или незнакомое; null — доступен.
  final String? reason;

  /// Только у Telegram: номер бота входа; null — вход через Telegram выключен.
  final int? botId;
}

/// Контакт поддержки (`SUPPORT_CONTACT`).
class SupportContact {
  SupportContact({required this.text, required this.url});

  factory SupportContact.fromJson(JsonReader r) =>
      SupportContact(text: r.string('text'), url: Uri.parse(r.string('url')));

  final String text;
  final Uri url;
}

/// Конфигурация клиента (`GET /v1/config`) — поля, которые нужны приложению; остальные пропускаются.
class ClientConfig {
  ClientConfig({
    required this.email,
    required this.telegram,
    this.google,
    required this.minClientVersions,
    required this.supportContact,
    required this.cabinetUrl,
    required this.apiEndpoints,
    required this.subEndpoints,
  });

  factory ClientConfig.fromJson(JsonReader r) {
    final signIn = r.object('sign_in');
    final mins = r.object('min_client_versions');
    return ClientConfig(
      email: SignInMethodState.fromJson(signIn.object('email')),
      telegram: SignInMethodState.fromJson(signIn.object('telegram')),
      google: signIn.has('google')
          ? SignInMethodState.fromJson(signIn.object('google'))
          : null,
      minClientVersions: {for (final k in mins.keys) k: mins.integer(k)},
      supportContact: r.has('support_contact')
          ? SupportContact.fromJson(r.object('support_contact'))
          : null,
      cabinetUrl: _optUri(r, 'cabinet_url'),
      apiEndpoints: [for (final s in r.strings('api_endpoints')) Uri.parse(s)],
      subEndpoints: [for (final s in r.strings('sub_endpoints')) Uri.parse(s)],
    );
  }

  final SignInMethodState email;
  final SignInMethodState telegram;

  /// Вход через Google (`sign_in.google`); null — панель старше 28.10.2026 (поля нет): кнопки нет, причина — в журнале
  /// приложения.
  final SignInMethodState? google;

  /// Минимальная сборка по платформам (`android` → versionCode); платформы нет — минимума нет.
  final Map<String, int> minClientVersions;

  /// null — контакт не настроен на панели (интерфейс так и пишет).
  final SupportContact? supportContact;

  /// Origin кабинета: одноразовые ссылки, мост входа через Telegram, пути App Link; null — не задан.
  final Uri? cabinetUrl;
  final List<Uri> apiEndpoints;
  final List<Uri> subEndpoints;
}

Uri? _optUri(JsonReader r, String key) {
  final s = r.optString(key);
  return s == null ? null : Uri.parse(s);
}

/// Одноразовая ссылка входа в кабинет (`POST /v1/me/handoff`): код во фрагменте, 60 с, один раз.
class Handoff {
  Handoff({required this.url, required this.expiresAt});

  factory Handoff.fromJson(JsonReader r) => Handoff(
    url: Uri.parse(r.string('url')),
    expiresAt: r.dateTime('expires_at'),
  );

  final Uri url;
  final DateTime expiresAt;

  /// Код входа — в адресе: в журнал адрес не пишется.
  @override
  String toString() => 'Handoff(until $expiresAt)';
}

/// Ссылка на бота с кодом привязки Telegram (`POST /v1/me/telegram/link`).
class TelegramLink {
  TelegramLink({required this.url, required this.expiresAt});

  factory TelegramLink.fromJson(JsonReader r) => TelegramLink(
    url: Uri.parse(r.string('url')),
    expiresAt: r.dateTime('expires_at'),
  );

  final Uri url;
  final DateTime expiresAt;

  @override
  String toString() => 'TelegramLink(until $expiresAt)';
}

/// Начатая попытка входа или привязки через Google (`POST /v1/auth/google/start`, `POST /v1/me/google/link`): адрес Google
/// для браузера и срок попытки.
class GoogleStart {
  GoogleStart({required this.url, required this.expiresAt});

  factory GoogleStart.fromJson(JsonReader r) => GoogleStart(
    url: Uri.parse(r.string('url')),
    expiresAt: r.dateTime('expires_at'),
  );

  final Uri url;
  final DateTime expiresAt;

  /// Адрес с state попытки в журнал не пишется.
  @override
  String toString() => 'GoogleStart(until $expiresAt)';
}

/// Попытка входа приложения на компьютере через Telegram-виджет (`POST /v1/auth/telegram/app/start`): страница кабинета
/// для браузера и срок попытки.
class TelegramAppStart {
  TelegramAppStart({required this.url, required this.expiresAt});

  factory TelegramAppStart.fromJson(JsonReader r) => TelegramAppStart(
    url: Uri.parse(r.string('url')),
    expiresAt: r.dateTime('expires_at'),
  );

  final Uri url;
  final DateTime expiresAt;

  /// Адрес с номером попытки в журнал не пишется.
  @override
  String toString() => 'TelegramAppStart(until $expiresAt)';
}

/// Итог привязки Google (`POST /v1/me/google`): `linked` или `already_linked` и подтверждённая почта Google (null — нет).
class GoogleLinkResult {
  GoogleLinkResult({required this.outcome, required this.email});

  factory GoogleLinkResult.fromJson(JsonReader r) => GoogleLinkResult(
    outcome: r.string('outcome'),
    email: r.optString('email'),
  );

  final String outcome;
  final String? email;

  bool get alreadyLinked => outcome == 'already_linked';
}

/// Действует ли настройка (`SettingEffective`).
class SettingEffective {
  SettingEffective({required this.active, required this.reason});

  factory SettingEffective.fromJson(JsonReader r) => SettingEffective(
    active: r.boolean('active'),
    reason: r.optString('reason'),
  );

  final bool active;

  /// `off`, `email_missing`, `telegram_not_linked`, … или незнакомое; null — действует.
  final String? reason;
}

/// Описание настройки аккаунта или устройства (`AccountSettingView`, `SettingView`): тексты — на языке ответа.
class SettingSpec {
  SettingSpec({
    required this.key,
    required this.kind,
    required this.values,
    required this.defaultValue,
    required this.excludes,
    required this.title,
    required this.description,
    required this.where,
    required this.valueTitles,
    this.deviceTypes = const [],
    this.items = const {},
    this.maxItems,
    this.disjoint = const [],
  });

  factory SettingSpec.fromJson(JsonReader r) {
    final items = r.optObject('items');
    return SettingSpec(
      key: r.string('key'),
      kind: r.string('kind'),
      values: r.optStrings('values') ?? const [],
      defaultValue: r.value('default'),
      excludes: r.optStrings('excludes') ?? const [],
      title: r.string('title'),
      description: r.string('description'),
      where: r.string('where'),
      valueTitles: r.optStringMap('value_titles') ?? const {},
      deviceTypes: r.optStrings('device_types') ?? const [],
      items: items == null
          ? const {}
          : {for (final k in items.keys) k: items.strings(k)},
      maxItems: r.optInt('max_items'),
      disjoint: r.optStrings('disjoint') ?? const [],
    );
  }

  final String key;

  /// `bool`, `enum`, `list` или незнакомое (интерфейс показывает такую настройку только описанием).
  final String kind;
  final List<String> values;
  final Object? defaultValue;
  final List<String> excludes;
  final String title;
  final String description;
  final String where;
  final Map<String, String> valueTitles;

  /// Только у настроек устройств: для каких типов устройств.
  final List<String> deviceTypes;

  /// Только у списков: готовые записи по группам (например, приложения).
  final Map<String, List<String>> items;
  final int? maxItems;

  /// Списки, с которыми у этого записи не пересекаются (запись уходит из другого сама, `removed`).
  final List<String> disjoint;

  static const kindBool = 'bool';
  static const kindEnum = 'enum';
  static const kindList = 'list';

  /// Название варианта на языке ответа; нет — значение как есть.
  String valueTitle(String v) => valueTitles[v] ?? v;
}

/// Настройки аккаунта (`GET /v1/me/settings`).
class AccountSettings {
  AccountSettings({
    required this.lang,
    required this.specs,
    required this.values,
    required this.effective,
    required this.reasonTitles,
  });

  factory AccountSettings.fromJson(JsonReader r) {
    final values = r.object('settings');
    return AccountSettings(
      lang: r.string('lang'),
      specs: r.objects('specs', SettingSpec.fromJson),
      values: {for (final k in values.keys) k: values.value(k)},
      effective: r.objectMap('effective', SettingEffective.fromJson),
      reasonTitles: r.stringMap('reason_titles'),
    );
  }

  final String lang;
  final List<SettingSpec> specs;
  final Map<String, Object?> values;
  final Map<String, SettingEffective> effective;
  final Map<String, String> reasonTitles;
}

/// Ответ на изменение настроек аккаунта (`AccountSettingsChange`).
class AccountSettingsChange {
  AccountSettingsChange({
    required this.values,
    required this.switchedOff,
    required this.effective,
  });

  factory AccountSettingsChange.fromJson(JsonReader r) {
    final values = r.object('settings');
    return AccountSettingsChange(
      values: {for (final k in values.keys) k: values.value(k)},
      switchedOff: r.strings('switched_off'),
      effective: r.objectMap('effective', SettingEffective.fromJson),
    );
  }

  final Map<String, Object?> values;
  final List<String> switchedOff;
  final Map<String, SettingEffective> effective;
}

/// Клиент сессии по `User-Agent` (`ClientInfo`).
class ClientInfo {
  ClientInfo({
    required this.app,
    this.platform,
    this.version,
    this.browser,
    this.os,
  });

  factory ClientInfo.fromJson(JsonReader r) => ClientInfo(
    app: r.boolean('app'),
    platform: r.optString('platform'),
    version: r.optString('version'),
    browser: r.optString('browser'),
    os: r.optString('os'),
  );

  final bool app;
  final String? platform;
  final String? version;
  final String? browser;
  final String? os;
}

/// Действующая сессия (`SessionInfo`) — без адреса.
class SessionInfo {
  SessionInfo({
    required this.id,
    required this.method,
    required this.kind,
    required this.client,
    required this.country,
    required this.createdAt,
    required this.lastUsedAt,
    required this.expiresAt,
    required this.twoFactor,
    required this.current,
  });

  factory SessionInfo.fromJson(JsonReader r) => SessionInfo(
    id: r.integer('id'),
    method: r.string('method'),
    kind: r.string('kind'),
    client: ClientInfo.fromJson(r.object('client')),
    country: r.optString('country'),
    createdAt: r.dateTime('created_at'),
    lastUsedAt: r.dateTime('last_used_at'),
    expiresAt: r.dateTime('expires_at'),
    twoFactor: r.boolean('two_factor'),
    current: r.boolean('current'),
  );

  final int id;

  /// `email`, `telegram_widget`, `telegram_webapp`, `handoff`, `telegram_bot` или незнакомое.
  final String method;

  /// `web` или `app`.
  final String kind;
  final ClientInfo client;
  final String? country;
  final DateTime createdAt;
  final DateTime lastUsedAt;
  final DateTime expiresAt;
  final bool twoFactor;
  final bool current;
}

/// Код подтверждения отправлен (`ActionCode`).
class ActionCode {
  ActionCode({
    required this.channel,
    required this.to,
    required this.request,
    required this.expiresAt,
  });

  factory ActionCode.fromJson(JsonReader r) => ActionCode(
    channel: r.string('channel'),
    to: r.string('to'),
    request: r.string('request'),
    expiresAt: r.dateTime('expires_at'),
  );

  final String channel;

  /// Куда отправлен: почта маской или «Telegram».
  final String to;
  final String request;
  final DateTime expiresAt;
}

/// Первый шаг удаления аккаунта (`DeletionStart`).
class DeletionStart {
  DeletionStart({
    required this.method,
    required this.code,
    required this.dueIfConfirmed,
  });

  factory DeletionStart.fromJson(JsonReader r) => DeletionStart(
    method: r.string('method'),
    code: r.has('code') ? ActionCode.fromJson(r.object('code')) : null,
    dueIfConfirmed: r.dateTime('due_if_confirmed'),
  );

  /// `two_factor`, `email` или `telegram`.
  final String method;

  /// null — подтверждение кодом 2FA (кода на почту нет).
  final ActionCode? code;
  final DateTime dueIfConfirmed;
}

/// Запрос на удаление аккаунта (`SelfDeletion`).
class SelfDeletion {
  SelfDeletion({
    required this.id,
    required this.state,
    required this.requestedAt,
    required this.dueAt,
    required this.byUser,
    required this.started,
    required this.cancelledAt,
  });

  factory SelfDeletion.fromJson(JsonReader r) => SelfDeletion(
    id: r.integer('id'),
    state: r.string('state'),
    requestedAt: r.dateTime('requested_at'),
    dueAt: r.dateTime('due_at'),
    byUser: r.boolean('by_user'),
    started: r.boolean('started'),
    cancelledAt: r.optDateTime('cancelled_at'),
  );

  final int id;

  /// `scheduled`, `cancelled`, `done`.
  final String state;
  final DateTime requestedAt;
  final DateTime dueAt;
  final bool byUser;

  /// Удаление началось (устройства отозваны) — отменить нельзя.
  final bool started;
  final DateTime? cancelledAt;

  bool get scheduled => state == 'scheduled';
}

/// Приглашения (`ReferralStatus`).
class ReferralStatus {
  ReferralStatus({
    required this.enabled,
    required this.bonusDays,
    required this.maxPerYear,
    required this.code,
    required this.invited,
    required this.rewarded,
    required this.pending,
    required this.rewardsLeft,
    required this.canAccept,
    required this.acceptUntil,
    required this.acceptedStatus,
  });

  factory ReferralStatus.fromJson(JsonReader r) => ReferralStatus(
    enabled: r.boolean('enabled'),
    bonusDays: r.integer('bonus_days'),
    maxPerYear: r.integer('max_per_year'),
    code: r.optString('code'),
    invited: r.integer('invited'),
    rewarded: r.integer('rewarded'),
    pending: r.integer('pending'),
    rewardsLeft: r.integer('rewards_left'),
    canAccept: r.boolean('can_accept'),
    acceptUntil: r.optDateTime('accept_until'),
    acceptedStatus: r.optObject('accepted')?.string('status'),
  );

  final bool enabled;
  final int bonusDays;
  final int maxPerYear;

  /// Свой код; null — ещё не создан (`POST /v1/me/referral`).
  final String? code;
  final int invited;
  final int rewarded;
  final int pending;
  final int rewardsLeft;
  final bool canAccept;
  final DateTime? acceptUntil;

  /// Состояние принятого самим пользователем приглашения (`pending`, `rewarded`, `rejected`); null — не принимал.
  final String? acceptedStatus;
}
