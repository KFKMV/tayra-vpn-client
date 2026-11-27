// Значок Tayra в трее Windows (W3; docs/08, «Трей, автозапуск и уведомления (W3)»): знак состояния VPN, подсказка с
// местом (без адресов и других параметров серверов) и меню «Открыть Tayra», «Подключить»/«Отключить», «Закрыть
// приложение» (отключает VPN этого пользователя и закрывает приложение — windows_shell.dart, WindowsShell.quit). Сам
// значок рисует раннер (app/windows/runner/windows_shell.cpp); здесь — что показать ([trayViewFor], чистая функция) и что
// делает пункт «Подключить»/«Отключить» ([WindowsTray.toggle]: те же шаги и правила владельца, что у кнопки главного
// экрана).

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../../l10n/app_localizations.dart';
import '../../account/account_controller.dart';
import '../../errors/error_text.dart';
import '../../log.dart';
import '../../vpn/vpn_controller.dart';
import 'windows_shell_api.g.dart';

/// Подсказка значка — до 127 знаков (NOTIFYICONDATAW.szTip); длиннее раннер обрезает, здесь — тоже, чтобы обрезка была
/// видна в тестах, а не только на машине.
const trayTooltipMax = 127;

/// Что делает пункт «Подключить»/«Отключить» сейчас.
enum TrayToggle {
  /// Пункта нет: в Tayra не выполнен вход или устройства ещё нет (подключать нечего).
  none,

  /// «Подключить».
  connect,

  /// «Отключить» (в том числе снять блокировку, пока kill switch держит без туннеля).
  disconnect,
}

/// Значок и действие пункта меню для состояния VPN.
class TrayState {
  const TrayState({
    required this.icon,
    required this.toggle,
    required this.toggleEnabled,
  });

  final TrayIcon icon;
  final TrayToggle toggle;
  final bool toggleEnabled;

  @override
  bool operator ==(Object other) =>
      other is TrayState &&
      other.icon == icon &&
      other.toggle == toggle &&
      other.toggleEnabled == toggleEnabled;

  @override
  int get hashCode => Object.hash(icon, toggle, toggleEnabled);

  @override
  String toString() =>
      'TrayState(${icon.name}, ${toggle.name}, '
      '${toggleEnabled ? 'enabled' : 'disabled'})';
}

/// Kill switch службы держит без туннеля: интернет компьютера закрыт.
bool killSwitchHolding(VpnStatus s) => isKillSwitchHold(s.hold);

/// Состояние трея по состоянию VPN, владельцу устройства и входу (чистая функция; test/windows_tray_test.dart):
///   - служба недоступна — `failed`, пункт недоступен (команду некому принять);
///   - kill switch держит без туннеля — `holding`, «Отключить» (снять блокировку); его можно и не владельцу (решение
///     01.11.2026: интернет закрыт и у него);
///   - подключено — `connected`; подключаемся, проверяем, переподключаемся, отключаемся — `connecting`; отказ —
///     `failed`; не подключено — `disconnected`;
///   - VPN компьютера настроил другой пользователь Windows — пункт виден, но недоступен (как кнопка главного экрана);
///   - вход не выполнен или устройства нет — пункта нет.
TrayState trayStateFor({
  required VpnStatus status,
  required VpnOwner owner,
  required bool hasDevice,
}) {
  final holding = killSwitchHolding(status);
  final TrayIcon icon;
  if (!status.serviceBound) {
    icon = TrayIcon.failed;
  } else if (holding) {
    icon = TrayIcon.holding;
  } else {
    icon = switch (status.state) {
      VpnStateKind.connected => TrayIcon.connected,
      VpnStateKind.disconnected => TrayIcon.disconnected,
      VpnStateKind.failed => TrayIcon.failed,
      VpnStateKind.connecting ||
      VpnStateKind.probing ||
      VpnStateKind.checking ||
      VpnStateKind.selecting ||
      VpnStateKind.reconnecting ||
      VpnStateKind.disconnecting => TrayIcon.connecting,
    };
  }
  final other = owner == VpnOwner.other;
  if (holding && status.serviceBound) {
    // «Отключить» при удержании — и владельцу, и другому пользователю (у другого — даже без входа в Tayra).
    return TrayState(
      icon: icon,
      toggle: TrayToggle.disconnect,
      toggleEnabled: true,
    );
  }
  if (!hasDevice && !other) {
    return TrayState(icon: icon, toggle: TrayToggle.none, toggleEnabled: false);
  }
  final active =
      status.state != VpnStateKind.disconnected &&
      status.state != VpnStateKind.failed;
  return TrayState(
    icon: icon,
    toggle: active ? TrayToggle.disconnect : TrayToggle.connect,
    toggleEnabled:
        status.serviceBound &&
        !other &&
        status.state != VpnStateKind.disconnecting,
  );
}

/// Текст состояния для подсказки (те же строки, что у главного экрана).
String trayStateText(AppLocalizations l, VpnStatus s) {
  if (!s.serviceBound) return l.trayServiceUnavailable;
  if (killSwitchHolding(s)) return l.trayHolding;
  return switch (s.state) {
    VpnStateKind.connected => l.vpnStateConnected,
    VpnStateKind.disconnected => l.vpnStateDisconnected,
    VpnStateKind.failed => l.vpnStateFailed,
    VpnStateKind.connecting => l.vpnStateConnecting,
    VpnStateKind.probing => l.vpnStateProbing,
    VpnStateKind.checking => l.vpnStateChecking,
    VpnStateKind.selecting => l.vpnStateSelecting,
    VpnStateKind.reconnecting => l.vpnStateReconnecting,
    VpnStateKind.disconnecting => l.vpnStateDisconnecting,
  };
}

/// Место текущего входа («Германия, Франкфурт» — как под кнопкой главного экрана); нет — null. Только страна и город:
/// адресов, имён нод и ключей тут нет.
String? currentPlace(
  VpnStatus s,
  String Function(String country, String? city) placeName,
) {
  final key = s.current;
  if (key == null) return null;
  for (final v in s.variants) {
    if (v.key == key && v.country.isNotEmpty) {
      return placeName(v.country, v.city);
    }
  }
  return null;
}

/// Вид значка для раннера ([TrayView]) на языке [l].
TrayView trayViewFor({
  required AppLocalizations l,
  required VpnStatus status,
  required TrayState state,
  required String? place,
}) {
  final text = trayStateText(l, status);
  var tooltip = place != null && status.state == VpnStateKind.connected
      ? l.trayTooltipPlace(text, place)
      : l.trayTooltip(text);
  if (tooltip.length > trayTooltipMax) {
    tooltip = '${tooltip.substring(0, trayTooltipMax - 1)}…';
  }
  return TrayView(
    icon: state.icon,
    tooltip: tooltip,
    openLabel: l.trayOpen,
    toggleLabel: switch (state.toggle) {
      TrayToggle.none => null,
      TrayToggle.connect => l.vpnConnect,
      TrayToggle.disconnect => l.vpnDisconnect,
    },
    toggleEnabled: state.toggleEnabled,
    quitLabel: l.trayQuit,
  );
}

/// Трей: следит за состоянием VPN, владельцем и устройством и обновляет значок; выполняет пункт «Подключить»/«Отключить».
class WindowsTray {
  WindowsTray({
    required this.host,
    required this.vpn,
    required this.account,
    required this.log,
    required this.strings,
    required this.lang,
    required this.showError,
  });

  final WindowsShellHostApi host;
  final VpnController vpn;
  final AccountController account;
  final AppLog log;

  /// Тексты на языке интерфейса сейчас (язык меняется в настройках — значок перерисовывается: [refresh]).
  final AppLocalizations Function() strings;

  /// Код языка для названий мест.
  final String Function() lang;

  /// Отказ пункта меню — пользователю (уведомление Windows: окна может не быть на экране).
  final void Function(String text) showError;

  TrayView? _shown;
  TrayState? _state;
  var _busy = false;
  final _subs = <void Function()>[];

  /// Состояние, которое показано сейчас (тесты).
  TrayState? get state => _state;

  /// Значок с текущим состоянием и подписки на его изменения.
  Future<void> start() async {
    void listen(Listenable x) {
      x.addListener(_changed);
      _subs.add(() => x.removeListener(_changed));
    }

    listen(vpn);
    listen(vpn.owner);
    listen(account);
    await refresh();
  }

  void _changed() => unawaited(refresh());

  /// Перерисовать значок, если что-то изменилось. Отказ раннера — строка журнала с местом (значок остаётся прежним).
  Future<void> refresh() async {
    final st = trayStateFor(
      status: vpn.value,
      owner: vpn.owner.value,
      hasDevice: account.device != null,
    );
    final view = trayViewFor(
      l: strings(),
      status: vpn.value,
      state: st,
      place: currentPlace(
        vpn.value,
        (c, city) => account.placeName(c, city, lang()),
      ),
    );
    final prev = _shown;
    if (prev != null && _same(prev, view)) return;
    _shown = view;
    final first = _state == null;
    _state = st;
    try {
      await host.setTray(view);
    } on PlatformException catch (e) {
      _shown = null;
      log.error(
        'windows tray: the icon is not ${first ? 'added' : 'updated'} (${e.code}): ${e.message}',
      );
      return;
    }
    if (prev == null || prev.icon != view.icon) {
      log.info(
        'windows tray: icon ${view.icon.name}, menu ${st.toggle.name}'
        '${st.toggle == TrayToggle.none || st.toggleEnabled ? '' : ' (disabled)'}',
      );
    }
  }

  static bool _same(TrayView a, TrayView b) =>
      a.icon == b.icon &&
      a.tooltip == b.tooltip &&
      a.openLabel == b.openLabel &&
      a.toggleLabel == b.toggleLabel &&
      a.toggleEnabled == b.toggleEnabled &&
      a.quitLabel == b.quitLabel;

  /// Пункт «Подключить»/«Отключить»: решение — по состоянию сейчас ([trayStateFor]), как у кнопки главного экрана
  /// («Подключить» — свежая лента от службы, затем `connect`; «Отключить» — `disconnect`). Пока команда идёт, второе
  /// нажатие — строка журнала. Отказ — текст с кодом пользователю ([showError]) и строка журнала.
  Future<void> toggle() async {
    final st = trayStateFor(
      status: vpn.value,
      owner: vpn.owner.value,
      hasDevice: account.device != null,
    );
    if (st.toggle == TrayToggle.none || !st.toggleEnabled) {
      log.warn(
        'windows tray: ${st.toggle.name} is not available now ($st): nothing is done',
      );
      return;
    }
    if (_busy) {
      log.info('windows tray: a command from the tray is already running');
      return;
    }
    _busy = true;
    try {
      if (st.toggle == TrayToggle.disconnect) {
        log.info('windows tray: disconnect');
        await vpn.disconnect();
      } else {
        log.info('windows tray: connect');
        await _connect();
      }
    } on SessionLost {
      return;
    } on VpnCommandError catch (e) {
      log.warn('windows tray: ${st.toggle.name} failed (${e.code})');
      if (st.toggle == TrayToggle.connect) {
        await vpn.recordConnectFailure(e.code);
      }
      showError(errorText(strings(), code: e.code, message: e.message));
    } on ApiException catch (e) {
      log.warn(
        'windows tray: connect failed, the feed is not ready (${e.code})',
      );
      await vpn.recordConnectFailure(e.code);
      showError(apiErrorText(strings(), e));
    } finally {
      _busy = false;
    }
  }

  /// Как «Подключить» главного экрана (home_screen.dart, `_connect`): лента — свежая по ETag; не обновилась —
  /// служба берёт сохранённую (строка журнала); ленты нет совсем — отказ с кодом (на Windows ленту от интерфейса служба
  /// не принимает).
  Future<void> _connect() async {
    try {
      await account.refreshFeed();
    } on ApiException catch (e) {
      if (account.feedBody == null) rethrow;
      log.warn(
        'windows tray: feed not refreshed before connecting (${e.code}): the vpn service uses the saved one',
      );
    }
    if (account.feedBody == null) {
      throw VpnCommandError('feed_missing', 'there is no native-v1 feed yet');
    }
    await vpn.connect();
  }

  void stop() {
    for (final s in _subs) {
      s();
    }
    _subs.clear();
  }
}
