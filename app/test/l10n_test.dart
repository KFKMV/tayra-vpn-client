import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:intl/date_symbol_data_local.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/errors/error_text.dart';
import 'package:tayra_vpn/src/errors/server_error_text.dart';
import 'package:tayra_vpn/src/update/release_list.dart';

import '../tool/gen_server_error_text.dart' as gen;

Map<String, Object?> _arb(String lang) =>
    jsonDecode(File('lib/l10n/app_$lang.arb').readAsStringSync())
        as Map<String, Object?>;

/// Тексты языка [lang] из поддерживаемых.
AppLocalizations _l(String lang) => lookupAppLocalizations(
  AppLocalizations.supportedLocales.firstWhere((l) => l.languageCode == lang),
);

void main() {
  // В приложении данные дат загружают делегаты локализации Flutter; в чистом тесте — сами.
  setUpAll(() => initializeDateFormatting());

  test('ru has every key of the en template and nothing else', () {
    Set<String> keys(String lang) =>
        _arb(lang).keys.where((k) => !k.startsWith('@')).toSet();
    expect(keys('ru'), keys('en'));
  });

  test('known codes get their text, unknown — server text and the code', () {
    final ru = _l('ru');
    expect(
      errorText(ru, code: 'network', message: 'x'),
      startsWith('Нет связи'),
    );
    // Коды http_* — тексты раздела errors словаря панели; http_error — со статусом.
    expect(
      errorText(ru, code: 'http_502', message: 'x', status: 502),
      startsWith('Сервер временно недоступен'),
    );
    expect(
      errorText(ru, code: 'http_error', message: 'x', status: 418),
      contains('418'),
    );
    expect(
      errorText(
        ru,
        code: 'device_limit_reached',
        message: 'x',
        params: {'limit': 5},
      ),
      contains('5 устройств'),
    );
    expect(
      errorText(ru, code: 'device_limit_reached', message: 'device limit'),
      'device limit (device_limit_reached)',
    );
    expect(
      errorText(ru, code: 'future_code', message: 'Something new'),
      'Something new (future_code)',
    );
    final en = _l('en');
    expect(
      apiErrorText(en, ApiException(code: 'engine_not_built', message: 'x')),
      contains('does not include the VPN engine'),
    );
  });

  test(
    'codes of the core and the vpn service have their own texts in en and ru',
    () {
      const codes = [
        'feed_missing', 'feed_json_invalid', 'feed_schema_unsupported', //
        'feed_requirement_unknown', 'engine_unsupported', 'engine_not_built',
        'engine_start_failed', 'profile_unsupported', 'endpoint_invalid',
        'endpoint_not_found', 'no_usable_endpoint', 'tunnel_options_invalid',
        'node_resolve_failed', 'protect_failed', 'wg_private_key_missing',
        'wg_private_key_invalid', 'wg_key_store_failed', 'probe_failed',
        'tunnel_closed', 'network_unavailable', 'tun_establish_failed',
        'apps_none_installed', 'vpn_permission_denied', 'vpn_revoked',
        'vpn_service_unavailable', 'feed_source_missing', //
        'protocol_not_responding', 'place_not_responding',
        'no_working_endpoint', 'battery_settings_unavailable', //
        'vpn_settings_unavailable', 'not_supported_on_windows', //
        'vpn_service_spoofed', 'ipc_version_mismatch', 'ipc_client_rejected',
        'ipc_hello_required', 'ipc_method_unknown', 'ipc_frame_invalid',
        'ipc_frame_too_large',
      ];
      for (final lang in ['en', 'ru']) {
        final l = _l(lang);
        for (final c in codes) {
          final t = vpnErrorText(l, c);
          expect(t, isNot(contains('($c)')), reason: '$lang $c');
        }
        // internal_error у VPN — сбой в приложении, а не «на сервере».
        expect(vpnErrorText(l, 'internal_error'), l.errorVpnInternal);
      }
      expect(
        vpnErrorText(_l('ru'), 'wg_private_key_missing'),
        contains('AmneziaWG'),
      );
    },
  );

  test('every update code has its own text in en and ru', () {
    for (final lang in ['en', 'ru']) {
      final l = _l(lang);
      for (final c in UpdateCodes.all) {
        final t = errorText(l, code: c, message: c);
        expect(t, isNot(contains('($c)')), reason: '$lang $c');
      }
    }
  });

  test('every server code of the ARB has its text with params (server_error_text.dart is fresh)', () {
    final arb = _arb('en');
    final codes = {
      for (final k in arb.keys)
        if (k.startsWith('errors')) gen.codeOf(k),
    };
    expect(serverErrorCodes, codes);
    final en = _l('en');
    for (final k in arb.keys.where((k) => k.startsWith('errors'))) {
      final meta = arb['@$k'] as Map<String, Object?>?;
      final names =
          ((meta?['placeholders'] as Map<String, Object?>?) ?? const {}).keys;
      final params = {
        for (final n in names)
          n.endsWith('_') ? n.substring(0, n.length - 1) : n: 7,
      };
      expect(serverErrorText(en, gen.codeOf(k), params), isNotNull, reason: k);
    }
    // Нет подстановки — не текст с дырой, а текст сервера и код.
    expect(serverErrorText(en, 'device_name_invalid', const {}), isNull);
    expect(
      errorText(
        en,
        code: 'trial_network_limit',
        message: 'x',
        params: {'retry_at': '2026-10-25T08:00:00Z'},
      ),
      contains('2026'),
    );
    expect(
      errorText(
        en,
        code: 'account_merge_required',
        message: 'x',
        params: {'with': 'Telegram'},
      ),
      contains('“Telegram”'),
    );
  });
}
