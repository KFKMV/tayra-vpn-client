import 'package:intl/intl.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import 'server_error_text.dart';

/// Текст ошибки на языке пользователя по постоянному коду (docs/05-errors.md; VPN-system docs/21, «Как клиент
/// показывает ошибку»). Порядок: свои тексты приложения (клиентские коды и коды, у которых текст приложения точнее),
/// затем тексты кодов сервера (раздел errors словаря панели, server_error_text.dart) с подстановками из params, затем
/// общие тексты приложения для кодов без подстановки. Код, которого эта версия не знает, — текст источника (сервера,
/// службы) и код в скобках: это описанное правило, а не скрытая подстановка.
///
/// [settingTitle] — название настройки по ключу на языке интерфейса (из `GET /v1/settings` или `GET /v1/me/settings`):
/// у ошибок настроек ([settingErrorCodes]) ключи в `key` и `keys` заменяются названиями в кавычках, чтобы
/// пользователь видел «Приложения через VPN», а не `vpn_apps`. Названия нет (описание не загружено, ключ панели новее
/// приложения) — ключ как есть: по нему поддержка найдёт настройку (docs/05-errors.md, «Ошибки настроек»).
String errorText(
  AppLocalizations l, {
  required String code,
  required String message,
  Map<String, Object?> params = const {},
  int? status,
  SettingTitle? settingTitle,
}) {
  return _app(l, code, params, status) ??
      serverErrorText(l, code, _formatParams(l, code, params, settingTitle)) ??
      _generic(l, code) ??
      l.errorWithCode(message, code);
}

/// Выводы проверок блокировки (VPN-system docs/19; BlockReport.verdict).
const blockVerdicts = {
  'ip_port',
  'one_name',
  'node_label',
  'sni_zone',
  'throttling',
  'protocol_reset',
  'undetermined',
};

/// Что, похоже, блокирует сеть, — по выводу проверок; незнакомый вывод (новая версия службы) — «не определено».
String blockVerdictText(AppLocalizations l, String verdict) =>
    switch (verdict) {
      'ip_port' => l.blockVerdictIpPort,
      'one_name' => l.blockVerdictOneName,
      'node_label' => l.blockVerdictNodeLabel,
      'sni_zone' => l.blockVerdictSniZone,
      'throttling' => l.blockVerdictThrottling,
      'protocol_reset' => l.blockVerdictProtocolReset,
      _ => l.blockVerdictUndetermined,
    };

/// Что сделать пользователю на экране отказа по выводу проверок.
String blockAdviceText(AppLocalizations l, String verdict) => switch (verdict) {
  'ip_port' => l.blockAdviceAddress,
  // Протокол узнан и оборван — помогает другой протокол, как и при блокировке по имени.
  'one_name' ||
  'node_label' ||
  'sni_zone' ||
  'protocol_reset' => l.blockAdviceName,
  'throttling' => l.blockAdviceThrottling,
  _ => l.blockAdviceUndetermined,
};

/// Название настройки по ключу; null — названия нет.
typedef SettingTitle = String? Function(String key);

/// Коды ошибок настроек, у которых в `key` или `keys` — ключи настроек (VPN-system docs/04, «Настройки устройства»).
const settingErrorCodes = {
  'setting_not_for_device',
  'setting_unknown',
  'setting_value_invalid',
  'settings_conflict',
};

/// Текст отказа VPN-службы или ядра (состояние failed). `internal_error` здесь — сбой ядра или службы в приложении,
/// а не ошибка сервера, поэтому у него свой текст; остальные коды — как в [errorText].
String vpnErrorText(AppLocalizations l, String code) => code == 'internal_error'
    ? l.errorVpnInternal
    : errorText(l, code: code, message: code);

/// Текст ошибки API; [settingTitle] — как у [errorText].
String apiErrorText(
  AppLocalizations l,
  ApiException e, {
  SettingTitle? settingTitle,
}) => errorText(
  l,
  code: e.code,
  message: e.message,
  params: e.params,
  status: e.status,
  settingTitle: settingTitle,
);

/// Подстановки для текста: время (`retry_at` и другие `*_at`, RFC 3339) — датой и временем на языке пользователя;
/// у ошибок настроек — названия настроек вместо ключей (см. [errorText]).
Map<String, Object?> _formatParams(
  AppLocalizations l,
  String code,
  Map<String, Object?> p,
  SettingTitle? settingTitle,
) {
  final titles = settingTitle != null && settingErrorCodes.contains(code);
  if (!titles && !p.keys.any((k) => k.endsWith('_at'))) return p;
  final fmt = DateFormat.yMMMd(l.localeName).add_Hm();
  return {
    for (final MapEntry(:key, :value) in p.entries)
      key: switch (key) {
        'key' || 'keys' when titles => settingTitles(l, value, settingTitle),
        _ when key.endsWith('_at') && value is String =>
          switch (DateTime.tryParse(value)) {
            final t? => fmt.format(t.toLocal()),
            null => value,
          },
        _ => value,
      },
  };
}

/// Ключи настроек (`vpn_apps, vpn_apps_on` строкой или списком) — названиями в кавычках через запятую; ключ без названия —
/// как есть. Не ключи (не строка и не список) — значение без изменений.
Object? settingTitles(AppLocalizations l, Object? keys, SettingTitle title) {
  final list = switch (keys) {
    final String s => s.split(','),
    final List<Object?> xs => [for (final x in xs) '$x'],
    _ => null,
  };
  if (list == null) return keys;
  return [
    for (final k in list.map((x) => x.trim()).where((x) => x.isNotEmpty))
      switch (title(k)) {
        final t? => l.settingTitleQuoted(t),
        null => k,
      },
  ].join(', ');
}

String? _app(
  AppLocalizations l,
  String code,
  Map<String, Object?> params,
  int? status,
) {
  switch (code) {
    case ApiException.network:
      return l.errorNetwork;
    case ApiException.responseInvalid:
      return l.errorResponseInvalid;
    case ApiException.httpError:
      return status == null ? null : l.errorHttpStatus(status);
    case 'sign_in_code_invalid':
      return l.errorSignInCodeInvalid;
    case 'device_limit_reached':
      final limit = params['limit'];
      // Подстановки нет (панель старше 23.10.2026) — текст с кодом, а не «0 устройств».
      return limit is int ? l.errorDeviceLimitReached(limit) : null;
    // Итоги проверок блокировки в журнале переключений (docs/05-errors.md, «Проверки блокировок»): block_<вывод>.
    case String c
        when c.startsWith('block_') && blockVerdicts.contains(c.substring(6)):
      return blockVerdictText(l, c.substring(6));
    // Коды ядра tayra-core и VPN-службы (docs/05-errors.md, «Ядро» и «VPN-служба»).
    case 'feed_missing':
      return l.errorFeedMissing;
    case 'feed_json_invalid':
      return l.errorFeedJsonInvalid;
    case 'feed_requirement_unknown':
      return l.errorFeedRequirementUnknown;
    case 'engine_unsupported':
      return l.errorEngineUnsupported;
    case 'engine_not_built':
      return l.errorEngineNotBuilt;
    case 'engine_start_failed':
      return l.errorEngineStartFailed;
    case 'profile_unsupported':
      return l.errorProfileUnsupported;
    case 'endpoint_invalid':
      return l.errorEndpointInvalid;
    case 'endpoint_not_found':
      return l.errorEndpointNotFound;
    case 'no_usable_endpoint':
      return l.errorNoUsableEndpoint;
    case 'tunnel_options_invalid':
      return l.errorTunnelOptionsInvalid;
    case 'node_resolve_failed':
      return l.errorNodeResolveFailed;
    case 'protect_failed':
      return l.errorProtectFailed;
    case 'wg_private_key_missing':
      return l.errorWgPrivateKeyMissing;
    case 'wg_private_key_invalid':
      return l.errorWgPrivateKeyInvalid;
    case 'wg_key_store_failed':
      return l.errorWgKeyStoreFailed;
    case 'probe_failed':
      return l.errorProbeFailed;
    // Подбор «Авто» службы (docs/05-errors.md, «VPN-служба»).
    case 'protocol_not_responding':
      return l.errorProtocolNotResponding;
    case 'place_not_responding':
      return l.errorPlaceNotResponding;
    case 'no_working_endpoint':
      return l.errorNoWorkingEndpoint;
    case 'feed_source_missing':
      return l.errorFeedSourceMissing;
    case 'tunnel_closed':
      return l.errorTunnelClosed;
    case 'network_unavailable':
      return l.errorNetworkUnavailable;
    case 'tun_establish_failed':
      return l.errorTunEstablishFailed;
    case 'apps_none_installed':
      return l.errorAppsNoneInstalled;
    case 'vpn_permission_denied':
      return l.errorVpnPermissionDenied;
    case 'vpn_revoked':
      return l.errorVpnRevoked;
    case 'vpn_service_unavailable':
      return l.errorVpnServiceUnavailable;
    // Служба Windows и её канал (docs/05-errors.md, «Служба Windows»).
    case 'not_supported_on_windows':
      return l.errorNotSupportedOnWindows;
    case 'vpn_service_spoofed':
      return l.errorVpnServiceSpoofed;
    case 'ipc_version_mismatch':
      return l.errorIpcVersionMismatch;
    case 'ipc_client_rejected':
      return l.errorIpcClientRejected;
    case 'kill_switch_failed':
      return l.errorKillSwitchFailed;
    case 'vpn_not_owner':
      return l.errorVpnNotOwner;
    // Проверка сети мимо туннеля службой Windows: соединения блокирует программа на компьютере (docs/05-errors.md,
    // «Служба Windows»); `programs` — имена provider WFP других программ через запятую, если служба их нашла.
    case 'direct_tcp_blocked':
      final programs = params['programs'];
      return programs is String && programs.isNotEmpty
          ? l.errorDirectTcpBlockedBy(programs)
          : l.errorDirectTcpBlocked;
    case 'feed_source_invalid':
      return l.errorFeedSourceInvalid;
    // Стартовая лента упаковки бота службе Windows (feed.start, docs/05-errors.md, «Служба Windows»).
    case 'start_feed_off':
      return l.errorStartFeedOff;
    case 'start_feed_invalid':
      return l.errorStartFeedInvalid;
    case 'start_feed_signature_invalid':
      return l.errorStartFeedSignatureInvalid;
    case 'start_feed_expired':
      return l.errorStartFeedExpired;
    // Вход на компьютере через браузер с возвратом на loopback (account/loopback_sign_in.dart).
    case 'loopback_unavailable':
      return l.errorLoopbackUnavailable;
    // Запуск Tayra при входе в Windows (platform/windows/autostart.dart; docs/05-errors.md, «Windows: трей, автозапуск,
    // уведомления»): запись HKCU\…\Run не записалась или путь приложения для неё не годится.
    case 'autostart_unavailable' || 'autostart_path_invalid':
      return l.errorAutostartUnavailable;
    case 'loopback_timeout':
      return l.errorLoopbackTimeout;
    case 'loopback_request_invalid':
      return l.errorLoopbackRequestInvalid;
    // Несовпадение интерфейса и службы одной сборки (ошибка программы, а не пользователя): текст «что-то пошло не так
    // в VPN приложения», код и подробности — в журнале интерфейса.
    case 'ipc_hello_required' ||
        'ipc_method_unknown' ||
        'ipc_frame_invalid' ||
        'ipc_frame_too_large':
      return l.errorVpnInternal;
    case 'feed_schema_unsupported':
      return l.errorFeedSchemaUnsupported;
    case 'device_id_unavailable':
      return l.errorDeviceIdUnavailable;
    case 'browser_unavailable':
      return l.errorBrowserUnavailable;
    case 'share_unavailable':
      return l.errorShareUnavailable;
    case 'save_unavailable':
      return l.errorSaveUnavailable;
    case 'apps_list_unavailable':
      return l.errorAppsListUnavailable;
    // Вход через бота без доступа к панели (docs/05-errors.md, «Вход через бота без панели»).
    case 'bootstrap_not_started':
      return l.errorBootstrapNotStarted;
    case 'bootstrap_package_invalid':
      return l.errorBootstrapPackageInvalid;
    case 'bootstrap_package_foreign':
      return l.errorBootstrapPackageForeign;
    case 'bootstrap_package_expired':
      return l.errorBootstrapPackageExpired;
    case 'bootstrap_package_unsupported':
      return l.errorBootstrapPackageUnsupported;
    case 'bootstrap_clipboard_empty':
      return l.errorBootstrapClipboardEmpty;
    case 'bootstrap_store_failed':
      return l.errorBootstrapStoreFailed;
    case 'battery_settings_unavailable':
      return l.errorBatterySettingsUnavailable;
    case 'vpn_settings_unavailable':
      return l.errorVpnSettingsUnavailable;
    // Обновление по подписанному списку версий (docs/05-errors.md, «Обновления»).
    case 'update_list_unavailable':
      return l.errorUpdateListUnavailable;
    case 'update_list_invalid':
      return l.errorUpdateListInvalid;
    case 'update_list_signature_invalid':
      return l.errorUpdateListSignatureInvalid;
    case 'update_list_wrong_app':
      return l.errorUpdateListWrongApp;
    case 'update_list_expired':
      return l.errorUpdateListExpired;
    case 'update_list_rollback':
      return l.errorUpdateListRollback;
    case 'update_abi_unavailable':
      return l.errorUpdateAbiUnavailable;
    case 'update_download_failed':
      return l.errorUpdateDownloadFailed;
    case 'update_storage_failed':
      return l.errorUpdateStorageFailed;
    case 'update_size_mismatch':
      return l.errorUpdateSizeMismatch;
    case 'update_hash_mismatch':
      return l.errorUpdateHashMismatch;
    case 'update_cert_mismatch':
      return l.errorUpdateCertMismatch;
    case 'update_apk_invalid':
      return l.errorUpdateApkInvalid;
    case 'update_install_failed':
      return l.errorUpdateInstallFailed;
    case 'update_install_aborted':
      return l.errorUpdateInstallAborted;
    case 'update_install_blocked':
      return l.errorUpdateInstallBlocked;
    case 'update_install_blocked_auto_blocker':
      return l.errorUpdateInstallBlockedAutoBlocker;
    case 'update_install_conflict':
      return l.errorUpdateInstallConflict;
    case 'update_install_incompatible':
      return l.errorUpdateInstallIncompatible;
    case 'update_install_invalid':
      return l.errorUpdateInstallInvalid;
    case 'update_install_storage':
      return l.errorUpdateInstallStorage;
    case 'update_settings_unavailable':
      return l.errorUpdateSettingsUnavailable;
    // Обновление службой Windows (W4; docs/05-errors.md, «Обновления Windows»).
    case 'update_off':
      return l.errorUpdateOff;
    case 'update_busy':
      return l.errorUpdateBusy;
    case 'update_not_available':
      return l.errorUpdateNotAvailable;
    case 'update_signature_invalid':
      return l.errorUpdateSignatureInvalid;
    case 'update_installer_failed':
      return l.errorUpdateInstallerFailed;
  }
  return null;
}

/// Общие тексты, когда у кода сервера нет нужной подстановки (номер запроса, минуты).
String? _generic(AppLocalizations l, String code) => switch (code) {
  'internal_error' || 'request_timeout' => l.errorInternal,
  'rate_limited' || 'too_many_codes' => l.errorRateLimited,
  _ => null,
};
