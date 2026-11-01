import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:tayra_api/tayra_api.dart';

import '../log.dart';
import '../vpn/vpn_controller.dart';
import 'account_controller.dart';

/// Как приложение достаёт API — для пометок на экранах и запасного пути через туннель (docs/07, «Резервные адреса»):
///
/// - [usingReserve] — последний ответ пришёл с резервного адреса API или подписок: ненавязчивая пометка;
/// - [offered] — ни один адрес API не ответил, а сохранённая лента есть, и VPN не подключён: экран **предлагает**
///   подключить VPN по ней и повторить запросы через туннель. Само приложение VPN не включает: подключение уводит
///   в туннель весь трафик телефона и может спросить системное разрешение — это действие пользователя, а не скрытый
///   переход (решение — docs/07);
/// - [viaTunnel] — VPN поднят этим путём, и API снова отвечает через туннель (пакет приложения всегда в TUN —
///   `TayraVpnService.applyApps`). Адреса, полученные так из `GET /v1/config`, сохраняются ([AccountController.loadConfig]):
///   новые резервные домены доходят до приложения, даже когда все старые заблокированы.
class ApiRoute extends ChangeNotifier {
  ApiRoute({
    required this.api,
    required this.vpn,
    required this.account,
    required this.log,
  }) {
    api.endpoints.onChanged = notifyListeners;
    api.subEndpoints?.onChanged = notifyListeners;
    vpn.addListener(_onVpn);
    account.addListener(notifyListeners);
  }

  final TayraApi api;
  final VpnController vpn;
  final AccountController account;
  final AppLog log;

  var _pending = false;
  var _viaTunnel = false;

  /// Адреса подписок перебирает служба :vpn (лента — у неё): её пометка приходит с лентой.
  bool get usingReserve => api.endpoints.usingReserve || account.feedViaReserve;

  bool get viaTunnel => _viaTunnel;

  /// Ждём, пока VPN по сохранённой ленте подключится.
  bool get pending => _pending;

  bool get offered =>
      api.endpoints.allFailed &&
      account.feedBody != null &&
      !_pending &&
      !_vpnActive(vpn.value.state);

  static bool _vpnActive(VpnStateKind s) =>
      s != VpnStateKind.disconnected && s != VpnStateKind.failed;

  /// «Подключить и повторить»: VPN по сохранённой ленте службы; когда он подключится — конфигурация, аккаунт и лента
  /// заново через туннель. Отказ службы — [VpnCommandError] вызывающему (экран показывает текст по коду).
  Future<void> connectAndRetry() async {
    if (account.feedBody == null) {
      throw VpnCommandError('feed_missing', 'there is no saved native-v1 feed');
    }
    log.warn(
      'api: no address answers: connecting the vpn with the saved feed (user action) to reach the api through the tunnel',
    );
    _pending = true;
    notifyListeners();
    try {
      await vpn.connect();
    } on VpnCommandError {
      _pending = false;
      notifyListeners();
      rethrow;
    }
    _onVpn();
  }

  void _onVpn() {
    final st = vpn.value.state;
    if (_pending && st == VpnStateKind.connected) {
      _pending = false;
      _viaTunnel = true;
      log.info('api: vpn is connected: retrying the api through the tunnel');
      unawaited(_retry());
    } else if (_pending && st == VpnStateKind.failed) {
      _pending = false;
      log.warn(
        'api: vpn did not connect with the saved feed (${vpn.value.errorCode ?? 'no code'}): the api stays unreachable',
      );
    } else if (_viaTunnel && !_vpnActive(st)) {
      _viaTunnel = false;
      log.info('api: vpn is off: requests go directly again');
    }
    notifyListeners();
  }

  /// Повтор через туннель. Каждая ошибка — строка в журнале: экран покажет то, что загрузилось, а [offered] снова
  /// появится, если и через туннель адреса не отвечают.
  Future<void> _retry() async {
    await account.loadConfig();
    try {
      await account.refresh();
      await account.refreshFeed();
      log.info('api: account and feed refreshed through the tunnel');
    } on ApiException catch (e) {
      log.warn('api: refresh through the tunnel failed: ${e.code}');
    } on SessionLost {
      return;
    }
  }

  @override
  void dispose() {
    vpn.removeListener(_onVpn);
    account.removeListener(notifyListeners);
    super.dispose();
  }
}
