// Уведомления Windows (W3; docs/08, «Трей, автозапуск и уведомления (W3)»; docs/07, «Трей, автозапуск и уведомления
// Windows»): «VPN подключён», «VPN отключился» (без «Отключить»), «Интернет закрыт» (kill switch держит без туннеля),
// «VPN снова подключён» (после сна или смены сети) и «Новая версия». Каждое — своя настройка с явным значением по
// умолчанию (local_settings.dart); «Новая версия» — по настройке «Проверять обновления автоматически» (её находит
// автопроверка; отдельного переключателя нет, решение владельца 03.11.2026). Исключение — предупреждение «Интернет закрыт с включения компьютера»
// (решение владельца 03.11.2026): его показывают всегда — интернет закрыт, а вернуть его можно только «Отключить», и
// пользователь, выключивший «Интернет закрыт», иначе не узнал бы, почему на компьютере нет сети. Показывает раннер — уведомлением значка трея (Shell_NotifyIcon,
// NIF_INFO): Windows 10 и 11 выводят его всплывающим уведомлением и учитывают «Не беспокоить»; нажатие открывает окно.
// В тексте — только состояние, код отказа и место (страна, город): адресов, имён нод, ключей и протоколов нет.

import 'package:flutter/services.dart';

import '../../../l10n/app_localizations.dart';
import '../../errors/error_text.dart';
import '../../log.dart';
import '../../settings/local_settings.dart';
import '../../vpn/vpn_controller.dart';
import 'tray.dart';
import 'windows_shell_api.g.dart';

/// Вид уведомления и его настройка.
enum WindowsNotice {
  connected(notifyConnectedKey),
  lost(notifyLostKey),
  killSwitch(notifyKillSwitchKey),
  reconnected(notifyReconnectedKey),
  update(updateAutoCheckKey),

  /// Интернет закрыт с включения компьютера, VPN не подключился (`kill_switch_reason: boot_connect`): предупреждение
  /// безопасности, своей настройки нет — показывается всегда.
  bootHold(null);

  const WindowsNotice(this.settingKey);

  /// Ключ настройки уведомления (local_settings.dart); null — без настройки, показывается всегда.
  final String? settingKey;
}

/// Kill switch держит с включения компьютера, и VPN не подключён (отказ или идёт повтор службы).
bool _bootHolding(VpnStatus s) =>
    s.serviceBound &&
    s.hold?.reason == killSwitchBootHoldReason &&
    s.state == VpnStateKind.failed;

/// Какое уведомление вызывает переход [prev] → [next] (чистая функция; test/windows_notifications_test.dart). null —
/// никакого:
///   - первое состояние после запуска интерфейса — не переход (иначе каждый запуск сообщал бы «VPN подключён»);
///   - служба недоступна до или после — не переход VPN (это видно на значке трея);
///   - kill switch начал держать без туннеля после отказа — [WindowsNotice.killSwitch] (важнее «отключился»);
///   - стало «подключено»: из переподключения — [WindowsNotice.reconnected], иначе — [WindowsNotice.connected];
///   - было «подключено» или «переподключаемся» и стал отказ (без «Отключить»: тот идёт через «отключаемся») —
///     [WindowsNotice.lost];
///   - VPN компьютера у другого пользователя Windows ([otherOwner]) — только «Интернет закрыт»: остальное — его VPN, а
///     закрытый интернет касается и этого пользователя;
///   - интернет закрыт с включения компьютера и VPN не подключился — [WindowsNotice.bootHold], если о нём ещё не
///     предупреждали за это удержание ([bootWarned]; помнит [WindowsNotifier]): в том числе первым состоянием после
///     запуска интерфейса (Tayra запускается при входе в Windows уже после отказа) и другому пользователю. Пока
///     удержание идёт, других уведомлений нет: повторы службы («подключаемся» → отказ) не дают ни «Интернет закрыт»,
///     ни «VPN отключился».
WindowsNotice? noticeFor(
  VpnStatus? prev,
  VpnStatus next, {
  required bool otherOwner,
  bool bootWarned = false,
}) {
  if (next.hold?.reason == killSwitchBootHoldReason) {
    return _bootHolding(next) && !bootWarned ? WindowsNotice.bootHold : null;
  }
  if (prev == null || !prev.serviceBound || !next.serviceBound) return null;
  final wasHolding =
      killSwitchHolding(prev) && prev.state == VpnStateKind.failed;
  final holding = killSwitchHolding(next) && next.state == VpnStateKind.failed;
  if (holding && !wasHolding) return WindowsNotice.killSwitch;
  if (otherOwner) return null;
  if (next.state == VpnStateKind.connected &&
      prev.state != VpnStateKind.connected &&
      prev.state != VpnStateKind.checking) {
    return prev.state == VpnStateKind.reconnecting
        ? WindowsNotice.reconnected
        : WindowsNotice.connected;
  }
  if (next.state == VpnStateKind.failed &&
      !holding &&
      (prev.state == VpnStateKind.connected ||
          prev.state == VpnStateKind.reconnecting ||
          prev.state == VpnStateKind.checking)) {
    return WindowsNotice.lost;
  }
  return null;
}

/// Заголовок и текст уведомления [n] для состояния [s]; [place] — место текущего входа (или null).
(String, String) noticeText(
  AppLocalizations l,
  WindowsNotice n,
  VpnStatus s, {
  String? place,
  String? version,
}) => switch (n) {
  WindowsNotice.connected => (l.notifyConnected, place ?? l.vpnStateConnected),
  WindowsNotice.reconnected => (
    l.notifyReconnected,
    place ?? l.vpnStateConnected,
  ),
  WindowsNotice.lost => (
    l.notifyLost,
    vpnErrorText(l, s.errorCode ?? 'internal_error'),
  ),
  WindowsNotice.killSwitch => (l.notifyKillSwitch, l.homeKillSwitchHolding),
  WindowsNotice.bootHold => (l.notifyKillSwitch, l.homeKillSwitchBootHolding),
  WindowsNotice.update => (l.notifyUpdate, l.notifyUpdateBody(version ?? '')),
};

/// Уведомления по переходам VPN с учётом настроек.
class WindowsNotifier {
  WindowsNotifier({
    required this.host,
    required this.vpn,
    required this.settings,
    required this.log,
    required this.strings,
    required this.place,
  });

  final WindowsShellHostApi host;
  final VpnController vpn;
  final LocalSettingsStore settings;
  final AppLog log;
  final AppLocalizations Function() strings;

  /// Место текущего входа для текста (страна, город) или null.
  final String? Function(VpnStatus s) place;

  VpnStatus? _prev;

  /// О закрытом с включения компьютера интернете уже предупредили за это удержание (сбрасывается, когда удержание
  /// кончилось: подключено или «Отключить»).
  bool _bootWarned = false;

  void start() {
    // Первое состояние — точка отсчёта, не переход; кроме предупреждения о закрытом с включения компьютера интернете.
    _prev = null;
    _changed();
    vpn.addListener(_changed);
  }

  void stop() => vpn.removeListener(_changed);

  void _changed() {
    final next = vpn.value;
    final n = noticeFor(
      _prev,
      next,
      otherOwner: vpn.owner.value == VpnOwner.other,
      bootWarned: _bootWarned,
    );
    _prev = next;
    if (next.hold?.reason != killSwitchBootHoldReason) _bootWarned = false;
    if (n == WindowsNotice.bootHold) _bootWarned = true;
    if (n != null) show(n, next);
  }

  /// Уведомление [n], если его настройка включена; выключена — строка журнала (видно, почему его не было).
  /// Предупреждение без настройки ([WindowsNotice.bootHold]) — всегда, со строкой журнала о том, почему.
  Future<void> show(WindowsNotice n, VpnStatus s, {String? version}) async {
    final key = n.settingKey;
    if (key == null) {
      log.info(
        'windows notification ${n.name}: always shown (a safety notice: the internet is closed since windows '
        'started; $notifyKillSwitchKey does not apply)',
      );
    } else if (!settings.toggle(key)) {
      log.info('windows notification ${n.name}: off ($key=false)');
      return;
    }
    final (title, body) = noticeText(
      strings(),
      n,
      s,
      place: place(s),
      version: version,
    );
    await notify(title, body, what: n.name);
  }

  /// Новая версия (W4): выпуск, который нашла проверка службы (WindowsShell.watchUpdates).
  Future<void> updateAvailable(String version) =>
      show(WindowsNotice.update, vpn.value, version: version);

  /// Уведомление раннеру; отказ — строка журнала с местом (уведомление — не единственный путь: состояние видно и на
  /// значке, и в окне).
  Future<void> notify(String title, String body, {required String what}) async {
    try {
      await host.notify(title, body);
      log.info('windows notification $what shown');
    } on PlatformException catch (e) {
      log.error(
        'windows notification $what is not shown (${e.code}): ${e.message}',
      );
    }
  }
}
