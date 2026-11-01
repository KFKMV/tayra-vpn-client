// Сгенерировано tool/gen_server_error_text.dart из lib/l10n/app_en.arb — не править вручную.
//
// Текст кода ошибки сервера (раздел errors словаря панели) с подстановками из params. Подстановки нет —
// null: вызывающий показывает текст сервера и код в скобках (docs/05-errors.md), а не «пустую» подстановку.

import '../../l10n/app_localizations.dart';

/// Коды сервера, у которых есть текст в ARB.
const serverErrorCodes = {
  'account_merge_required',
  'ai_support_budget_exhausted',
  'ai_support_daily_limit',
  'ai_support_log_invalid',
  'ai_support_log_too_large',
  'ai_support_message_invalid',
  'ai_support_off',
  'ai_support_unavailable',
  'ai_support_user_off',
  'amneziawg_unavailable',
  'app_bootstrap_key_invalid',
  'app_bootstrap_no_servers',
  'app_bootstrap_not_found',
  'app_bootstrap_used',
  'bad_request_body',
  'block_report_node_unknown',
  'block_reports_daily_limit',
  'block_reports_off',
  'body_not_json',
  'bot_access_disabled',
  'bot_api_disabled',
  'bot_login_decided',
  'bot_login_denied',
  'bot_login_invalid',
  'bot_signature_invalid',
  'bot_two_factor_restricted',
  'bot_user_unknown',
  'check_request_invalid',
  'client_update_required',
  'code_invalid',
  'confirm_channel_missing',
  'confirm_code_invalid',
  'currency_not_accepted',
  'deletion_admin',
  'deletion_in_progress',
  'deletion_not_scheduled',
  'deletion_scheduled',
  'device_id_invalid',
  'device_ids_invalid',
  'device_limit_reached',
  'device_name_invalid',
  'device_not_app',
  'device_not_found',
  'device_platform_invalid',
  'device_type_invalid',
  'diagnostics_daily_limit',
  'diagnostics_empty',
  'diagnostics_storage_full',
  'diagnostics_too_large',
  'dns_check_not_found',
  'dns_check_off',
  'email_invalid',
  'email_not_sent',
  'entry_country_invalid',
  'entry_country_unavailable',
  'feed_format_unknown',
  'feed_wait_cursor_invalid',
  'feed_wait_full',
  'feed_wait_unavailable',
  'google_already_linked',
  'google_attempt_invalid',
  'google_cancelled',
  'google_disabled',
  'google_email_unverified',
  'google_failed',
  'google_link_required',
  'google_not_linked',
  'google_taken',
  'handoff_code_invalid',
  'http_404',
  'http_405',
  'http_500',
  'http_502',
  'http_503',
  'http_504',
  'http_error',
  'idempotency_key_invalid',
  'idempotency_key_reused',
  'instant_updates_off',
  'internal_error',
  'language_unsupported',
  'last_sign_in_method',
  'limit_invalid',
  'link_attempts_exceeded',
  'link_code_invalid',
  'link_not_for_device_type',
  'link_outcome_changed',
  'network',
  'nothing_to_update',
  'offset_invalid',
  'origin_not_allowed',
  'paid_plan_required',
  'payment_id_invalid',
  'payment_not_found',
  'payment_provider_unknown',
  'payment_state_invalid',
  'payments_test_mode',
  'place_invalid',
  'place_unavailable',
  'plan_device_limit',
  'plan_id_invalid',
  'plan_not_found',
  'plan_price_missing',
  'push_token_invalid',
  'push_updates_off',
  'rate_limited',
  'referral_already_accepted',
  'referral_code_invalid',
  'referral_disabled',
  'referral_same_owner',
  'referral_self',
  'referral_too_late',
  'report_invalid',
  'request_timeout',
  'response_not_encoded',
  'return_target_invalid',
  'rotate_keys_required',
  'router_firmware_invalid',
  'session_current',
  'session_not_found',
  'session_required',
  'session_scope_insufficient',
  'setting_not_for_device',
  'setting_unknown',
  'setting_value_invalid',
  'settings_conflict',
  'sign_in_blocked',
  'sign_in_code_invalid',
  'sign_in_method_disabled',
  'sign_in_request_required',
  'speed_limit_invalid',
  'subnet_invalid',
  'subnet_taken',
  'subscription_link_invalid',
  'subscription_required',
  'telegram_already_linked',
  'telegram_app_attempt_invalid',
  'telegram_bot_unresolved',
  'telegram_code_not_sent',
  'telegram_data_invalid',
  'telegram_disabled',
  'telegram_taken',
  'too_many_codes',
  'trial_already_used',
  'trial_device_id_invalid',
  'trial_device_used',
  'trial_mailbox_used',
  'trial_network_limit',
  'trial_telegram_used',
  'tunnel_network_full',
  'tunnel_network_unavailable',
  'two_factor_already_enabled',
  'two_factor_not_set_up',
  'unpaid_invoices_limit',
  'vpn_suspended',
  'wg_key_in_use',
  'wg_key_invalid',
  'wg_key_not_for_device_type',
  'wireguard_gateway_unavailable',
  'wireguard_protocol_invalid',
};

String? serverErrorText(
  AppLocalizations l,
  String code,
  Map<String, Object?> p,
) {
  switch (code) {
    case 'account_merge_required':
      final args = [p['with']];
      if (args.contains(null)) return null;
      return l.errorsAccountMergeRequired(args[0]!);
    case 'ai_support_budget_exhausted':
      return l.errorsAiSupportBudgetExhausted;
    case 'ai_support_daily_limit':
      return l.errorsAiSupportDailyLimit;
    case 'ai_support_log_invalid':
      return l.errorsAiSupportLogInvalid;
    case 'ai_support_log_too_large':
      final args = [p['max_kb']];
      if (args.contains(null)) return null;
      return l.errorsAiSupportLogTooLarge(args[0]!);
    case 'ai_support_message_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsAiSupportMessageInvalid(args[0]!);
    case 'ai_support_off':
      return l.errorsAiSupportOff;
    case 'ai_support_unavailable':
      return l.errorsAiSupportUnavailable;
    case 'ai_support_user_off':
      return l.errorsAiSupportUserOff;
    case 'amneziawg_unavailable':
      return l.errorsAmneziawgUnavailable;
    case 'app_bootstrap_key_invalid':
      return l.errorsAppBootstrapKeyInvalid;
    case 'app_bootstrap_no_servers':
      return l.errorsAppBootstrapNoServers;
    case 'app_bootstrap_not_found':
      return l.errorsAppBootstrapNotFound;
    case 'app_bootstrap_used':
      return l.errorsAppBootstrapUsed;
    case 'bad_request_body':
      final args = [p['detail']];
      if (args.contains(null)) return null;
      return l.errorsBadRequestBody(args[0]!);
    case 'block_report_node_unknown':
      final args = [p['node']];
      if (args.contains(null)) return null;
      return l.errorsBlockReportNodeUnknown(args[0]!);
    case 'block_reports_daily_limit':
      final args = [p['limit']];
      if (args.contains(null)) return null;
      return l.errorsBlockReportsDailyLimit(args[0]!);
    case 'block_reports_off':
      return l.errorsBlockReportsOff;
    case 'body_not_json':
      return l.errorsBodyNotJson;
    case 'bot_access_disabled':
      return l.errorsBotAccessDisabled;
    case 'bot_api_disabled':
      return l.errorsBotApiDisabled;
    case 'bot_login_decided':
      return l.errorsBotLoginDecided;
    case 'bot_login_denied':
      return l.errorsBotLoginDenied;
    case 'bot_login_invalid':
      return l.errorsBotLoginInvalid;
    case 'bot_signature_invalid':
      return l.errorsBotSignatureInvalid;
    case 'bot_two_factor_restricted':
      return l.errorsBotTwoFactorRestricted;
    case 'bot_user_unknown':
      return l.errorsBotUserUnknown;
    case 'check_request_invalid':
      final args = [p['field']];
      if (args.contains(null)) return null;
      return l.errorsCheckRequestInvalid(args[0]!);
    case 'client_update_required':
      final args = [p['min_version']];
      if (args.contains(null)) return null;
      return l.errorsClientUpdateRequired(args[0]!);
    case 'code_invalid':
      return l.errorsCodeInvalid;
    case 'confirm_channel_missing':
      return l.errorsConfirmChannelMissing;
    case 'confirm_code_invalid':
      return l.errorsConfirmCodeInvalid;
    case 'currency_not_accepted':
      final args = [p['currency']];
      if (args.contains(null)) return null;
      return l.errorsCurrencyNotAccepted(args[0]!);
    case 'deletion_admin':
      return l.errorsDeletionAdmin;
    case 'deletion_in_progress':
      return l.errorsDeletionInProgress;
    case 'deletion_not_scheduled':
      return l.errorsDeletionNotScheduled;
    case 'deletion_scheduled':
      return l.errorsDeletionScheduled;
    case 'device_id_invalid':
      return l.errorsDeviceIdInvalid;
    case 'device_ids_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsDeviceIdsInvalid(args[0]!);
    case 'device_limit_reached':
      final args = [p['limit']];
      if (args.contains(null)) return null;
      return l.errorsDeviceLimitReached(args[0]!);
    case 'device_name_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsDeviceNameInvalid(args[0]!);
    case 'device_not_app':
      final args = [p['type']];
      if (args.contains(null)) return null;
      return l.errorsDeviceNotApp(args[0]!);
    case 'device_not_found':
      return l.errorsDeviceNotFound;
    case 'device_platform_invalid':
      return l.errorsDevicePlatformInvalid;
    case 'device_type_invalid':
      return l.errorsDeviceTypeInvalid;
    case 'diagnostics_daily_limit':
      final args = [p['limit']];
      if (args.contains(null)) return null;
      return l.errorsDiagnosticsDailyLimit(args[0]!);
    case 'diagnostics_empty':
      return l.errorsDiagnosticsEmpty;
    case 'diagnostics_storage_full':
      return l.errorsDiagnosticsStorageFull;
    case 'diagnostics_too_large':
      final args = [p['max_kb']];
      if (args.contains(null)) return null;
      return l.errorsDiagnosticsTooLarge(args[0]!);
    case 'dns_check_not_found':
      return l.errorsDnsCheckNotFound;
    case 'dns_check_off':
      return l.errorsDnsCheckOff;
    case 'email_invalid':
      return l.errorsEmailInvalid;
    case 'email_not_sent':
      return l.errorsEmailNotSent;
    case 'entry_country_invalid':
      return l.errorsEntryCountryInvalid;
    case 'entry_country_unavailable':
      final args = [p['country']];
      if (args.contains(null)) return null;
      return l.errorsEntryCountryUnavailable(args[0]!);
    case 'feed_format_unknown':
      return l.errorsFeedFormatUnknown;
    case 'feed_wait_cursor_invalid':
      return l.errorsFeedWaitCursorInvalid;
    case 'feed_wait_full':
      return l.errorsFeedWaitFull;
    case 'feed_wait_unavailable':
      return l.errorsFeedWaitUnavailable;
    case 'google_already_linked':
      return l.errorsGoogleAlreadyLinked;
    case 'google_attempt_invalid':
      return l.errorsGoogleAttemptInvalid;
    case 'google_cancelled':
      return l.errorsGoogleCancelled;
    case 'google_disabled':
      return l.errorsGoogleDisabled;
    case 'google_email_unverified':
      return l.errorsGoogleEmailUnverified;
    case 'google_failed':
      return l.errorsGoogleFailed;
    case 'google_link_required':
      final args = [p['email']];
      if (args.contains(null)) return null;
      return l.errorsGoogleLinkRequired(args[0]!);
    case 'google_not_linked':
      return l.errorsGoogleNotLinked;
    case 'google_taken':
      return l.errorsGoogleTaken;
    case 'handoff_code_invalid':
      return l.errorsHandoffCodeInvalid;
    case 'http_404':
      return l.errorsHttp404;
    case 'http_405':
      return l.errorsHttp405;
    case 'http_500':
      return l.errorsHttp500;
    case 'http_502':
      return l.errorsHttp502;
    case 'http_503':
      return l.errorsHttp503;
    case 'http_504':
      return l.errorsHttp504;
    case 'http_error':
      final args = [p['status']];
      if (args.contains(null)) return null;
      return l.errorsHttpError(args[0]!);
    case 'idempotency_key_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsIdempotencyKeyInvalid(args[0]!);
    case 'idempotency_key_reused':
      return l.errorsIdempotencyKeyReused;
    case 'instant_updates_off':
      return l.errorsInstantUpdatesOff;
    case 'internal_error':
      final args = [p['request_id']];
      if (args.contains(null)) return null;
      return l.errorsInternalError(args[0]!);
    case 'language_unsupported':
      return l.errorsLanguageUnsupported;
    case 'last_sign_in_method':
      return l.errorsLastSignInMethod;
    case 'limit_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsLimitInvalid(args[0]!);
    case 'link_attempts_exceeded':
      return l.errorsLinkAttemptsExceeded;
    case 'link_code_invalid':
      return l.errorsLinkCodeInvalid;
    case 'link_not_for_device_type':
      final args = [p['type']];
      if (args.contains(null)) return null;
      return l.errorsLinkNotForDeviceType(args[0]!);
    case 'link_outcome_changed':
      return l.errorsLinkOutcomeChanged;
    case 'network':
      return l.errorsNetwork;
    case 'nothing_to_update':
      return l.errorsNothingToUpdate;
    case 'offset_invalid':
      return l.errorsOffsetInvalid;
    case 'origin_not_allowed':
      return l.errorsOriginNotAllowed;
    case 'paid_plan_required':
      return l.errorsPaidPlanRequired;
    case 'payment_id_invalid':
      return l.errorsPaymentIdInvalid;
    case 'payment_not_found':
      return l.errorsPaymentNotFound;
    case 'payment_provider_unknown':
      final args = [p['provider']];
      if (args.contains(null)) return null;
      return l.errorsPaymentProviderUnknown(args[0]!);
    case 'payment_state_invalid':
      return l.errorsPaymentStateInvalid;
    case 'payments_test_mode':
      return l.errorsPaymentsTestMode;
    case 'place_invalid':
      return l.errorsPlaceInvalid;
    case 'place_unavailable':
      final args = [p['country']];
      if (args.contains(null)) return null;
      return l.errorsPlaceUnavailable(args[0]!);
    case 'plan_device_limit':
      final args = [p['limit'], p['devices']];
      if (args.contains(null)) return null;
      return l.errorsPlanDeviceLimit(args[0]!, args[1]!);
    case 'plan_id_invalid':
      return l.errorsPlanIdInvalid;
    case 'plan_not_found':
      return l.errorsPlanNotFound;
    case 'plan_price_missing':
      final args = [p['currency']];
      if (args.contains(null)) return null;
      return l.errorsPlanPriceMissing(args[0]!);
    case 'push_token_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsPushTokenInvalid(args[0]!);
    case 'push_updates_off':
      return l.errorsPushUpdatesOff;
    case 'rate_limited':
      return l.errorsRateLimited;
    case 'referral_already_accepted':
      return l.errorsReferralAlreadyAccepted;
    case 'referral_code_invalid':
      return l.errorsReferralCodeInvalid;
    case 'referral_disabled':
      return l.errorsReferralDisabled;
    case 'referral_same_owner':
      return l.errorsReferralSameOwner;
    case 'referral_self':
      return l.errorsReferralSelf;
    case 'referral_too_late':
      final args = [p['days']];
      if (args.contains(null)) return null;
      return l.errorsReferralTooLate(args[0]!);
    case 'report_invalid':
      final args = [p['field']];
      if (args.contains(null)) return null;
      return l.errorsReportInvalid(args[0]!);
    case 'request_timeout':
      final args = [p['request_id']];
      if (args.contains(null)) return null;
      return l.errorsRequestTimeout(args[0]!);
    case 'response_not_encoded':
      return l.errorsResponseNotEncoded;
    case 'return_target_invalid':
      return l.errorsReturnTargetInvalid;
    case 'rotate_keys_required':
      return l.errorsRotateKeysRequired;
    case 'router_firmware_invalid':
      return l.errorsRouterFirmwareInvalid;
    case 'session_current':
      return l.errorsSessionCurrent;
    case 'session_not_found':
      return l.errorsSessionNotFound;
    case 'session_required':
      return l.errorsSessionRequired;
    case 'session_scope_insufficient':
      return l.errorsSessionScopeInsufficient;
    case 'setting_not_for_device':
      final args = [p['key'], p['type']];
      if (args.contains(null)) return null;
      return l.errorsSettingNotForDevice(args[0]!, args[1]!);
    case 'setting_unknown':
      final args = [p['key']];
      if (args.contains(null)) return null;
      return l.errorsSettingUnknown(args[0]!);
    case 'setting_value_invalid':
      final args = [p['key']];
      if (args.contains(null)) return null;
      return l.errorsSettingValueInvalid(args[0]!);
    case 'settings_conflict':
      final args = [p['keys']];
      if (args.contains(null)) return null;
      return l.errorsSettingsConflict(args[0]!);
    case 'sign_in_blocked':
      final args = [p['minutes']];
      if (args.contains(null)) return null;
      return l.errorsSignInBlocked(args[0]!);
    case 'sign_in_code_invalid':
      return l.errorsSignInCodeInvalid;
    case 'sign_in_method_disabled':
      final args = [p['method']];
      if (args.contains(null)) return null;
      return l.errorsSignInMethodDisabled(args[0]!);
    case 'sign_in_request_required':
      return l.errorsSignInRequestRequired;
    case 'speed_limit_invalid':
      final args = [p['min'], p['max']];
      if (args.contains(null)) return null;
      return l.errorsSpeedLimitInvalid(args[0]!, args[1]!);
    case 'subnet_invalid':
      return l.errorsSubnetInvalid;
    case 'subnet_taken':
      return l.errorsSubnetTaken;
    case 'subscription_link_invalid':
      return l.errorsSubscriptionLinkInvalid;
    case 'subscription_required':
      return l.errorsSubscriptionRequired;
    case 'telegram_already_linked':
      return l.errorsTelegramAlreadyLinked;
    case 'telegram_app_attempt_invalid':
      return l.errorsTelegramAppAttemptInvalid;
    case 'telegram_bot_unresolved':
      return l.errorsTelegramBotUnresolved;
    case 'telegram_code_not_sent':
      return l.errorsTelegramCodeNotSent;
    case 'telegram_data_invalid':
      return l.errorsTelegramDataInvalid;
    case 'telegram_disabled':
      return l.errorsTelegramDisabled;
    case 'telegram_taken':
      return l.errorsTelegramTaken;
    case 'too_many_codes':
      final args = [p['minutes']];
      if (args.contains(null)) return null;
      return l.errorsTooManyCodes(args[0]!);
    case 'trial_already_used':
      return l.errorsTrialAlreadyUsed;
    case 'trial_device_id_invalid':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsTrialDeviceIdInvalid(args[0]!);
    case 'trial_device_used':
      return l.errorsTrialDeviceUsed;
    case 'trial_mailbox_used':
      return l.errorsTrialMailboxUsed;
    case 'trial_network_limit':
      final args = [p['retry_at']];
      if (args.contains(null)) return null;
      return l.errorsTrialNetworkLimit(args[0]!);
    case 'trial_telegram_used':
      return l.errorsTrialTelegramUsed;
    case 'tunnel_network_full':
      return l.errorsTunnelNetworkFull;
    case 'tunnel_network_unavailable':
      return l.errorsTunnelNetworkUnavailable;
    case 'two_factor_already_enabled':
      return l.errorsTwoFactorAlreadyEnabled;
    case 'two_factor_not_set_up':
      return l.errorsTwoFactorNotSetUp;
    case 'unpaid_invoices_limit':
      final args = [p['max']];
      if (args.contains(null)) return null;
      return l.errorsUnpaidInvoicesLimit(args[0]!);
    case 'vpn_suspended':
      return l.errorsVpnSuspended;
    case 'wg_key_in_use':
      return l.errorsWgKeyInUse;
    case 'wg_key_invalid':
      return l.errorsWgKeyInvalid;
    case 'wg_key_not_for_device_type':
      final args = [p['type']];
      if (args.contains(null)) return null;
      return l.errorsWgKeyNotForDeviceType(args[0]!);
    case 'wireguard_gateway_unavailable':
      return l.errorsWireguardGatewayUnavailable;
    case 'wireguard_protocol_invalid':
      return l.errorsWireguardProtocolInvalid;
  }
  return null;
}
