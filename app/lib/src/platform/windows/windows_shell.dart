// Оболочка интерфейса Windows (W3; docs/08, «Трей, автозапуск и уведомления (W3)»): трей, закрытие окна в трей,
// закрытие приложения (с отключением VPN этого пользователя), автозапуск при входе в Windows, уведомления и передача
// настройки «Подключать VPN при включении компьютера» службе идут через мост раннера (pigeons/windows_shell_api.dart) и
// мост службы (PipeVpnBridge). Создаётся в main.dart только на Windows, после служб приложения.

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import '../../../l10n/app_localizations.dart';
import '../../account/account_controller.dart';
import '../../errors/error_text.dart';
import '../../log.dart';
import '../../settings/local_settings.dart';
import '../../update/update_controller.dart';
import '../../vpn/vpn_controller.dart';
import 'autostart.dart';
import 'notifications.dart';
import 'pipe_vpn_bridge.dart';
import 'tray.dart';
import 'windows_shell_api.g.dart';

/// Закрытие окна (раннер, WM_CLOSE): прятать в трей или закрыть приложение — по настройке [windowsCloseToTrayKey]
/// (чистая функция; test/windows_shell_test.dart). В трей — VPN работает дальше; закрыть приложение — VPN этого
/// пользователя отключается ([WindowsShell.quit]).
bool closeHidesToTray(LocalSettingsStore settings) =>
    settings.toggle(windowsCloseToTrayKey);

/// Сколько закрытие приложения ждёт отключения VPN (команда `disconnect` службе и состояние `disconnected`): служба
/// останавливает туннель и снимает фильтры kill switch за доли секунды–пару секунд, 10 с — с запасом. Не дождались —
/// приложение не закрывается: окно показывается с ошибкой (код `vpn_service_unavailable`), строка журнала (docs/07,
/// «Windows: закрытие приложения»).
const quitDisconnectWait = Duration(seconds: 10);

/// Что делает закрытие приложения с VPN ([quitVpnAction], чистая функция; test/windows_shell_test.dart).
enum QuitVpn {
  /// VPN этого пользователя не подключён (отключён или отказ без удержания kill switch): отключать нечего.
  nothing,

  /// Подключён, подключается, проверяет, переподключается или kill switch держит без туннеля (в том числе с включения
  /// компьютера): команда `disconnect` службе и ожидание `disconnected`.
  disconnect,

  /// Служба уже отключает VPN: только ожидание `disconnected`.
  wait,

  /// VPN компьютера настроил другой пользователь Windows: его VPN не трогаем, приложение закрывается (строка журнала).
  otherOwner,

  /// Служба недоступна: команду некому принять (туннель держит служба, без неё его нет) — приложение закрывается со
  /// строкой журнала.
  serviceUnavailable,
}

/// Закрытие приложения и VPN: по состоянию службы и владельцу устройства.
QuitVpn quitVpnAction(VpnStatus s, VpnOwner owner) {
  if (!s.serviceBound) return QuitVpn.serviceUnavailable;
  if (owner == VpnOwner.other) return QuitVpn.otherOwner;
  if (s.state == VpnStateKind.disconnecting) return QuitVpn.wait;
  final idle =
      (s.state == VpnStateKind.disconnected ||
          s.state == VpnStateKind.failed) &&
      !isKillSwitchHold(s.hold);
  return idle ? QuitVpn.nothing : QuitVpn.disconnect;
}

/// Пояснение «Tayra работает в трее» — при первом закрытии окна в трей, один раз ([windowsTrayNoticeShownKey]).
bool trayNoticeDue(LocalSettingsStore settings) =>
    !settings.toggle(windowsTrayNoticeShownKey);

/// Тексты на языке интерфейса вне виджетов (трей, уведомления): язык из настройки `language`, «как в системе» — язык
/// Windows; языка нет среди переводов — английский (как у MaterialApp, docs/07).
AppLocalizations shellStrings(LocalSettingsStore settings) {
  final lang = settings.value('language');
  final Locale want = lang == 'system'
      ? WidgetsBinding.instance.platformDispatcher.locale
      : Locale(lang);
  final supported = AppLocalizations.supportedLocales;
  final match =
      supported.where((l) => l.languageCode == want.languageCode).firstOrNull ??
      const Locale('en');
  return lookupAppLocalizations(match);
}

/// Трей, уведомления, автозапуск и закрытие окна. События раннера ([WindowsShellEvents]) — сюда.
class WindowsShell implements WindowsShellEvents {
  WindowsShell({
    required this.host,
    required this.vpn,
    required this.account,
    required this.settings,
    required this.log,
    required this.showMessage,
    AppLocalizations Function()? strings,
  }) : _strings = strings ?? (() => shellStrings(settings));

  final WindowsShellHostApi host;
  final VpnController vpn;
  final AccountController account;
  final LocalSettingsStore settings;
  final AppLog log;

  /// Сообщение поверх экрана (AppServices.showMessage): отказ отключения VPN перед закрытием приложения.
  final void Function(String text) showMessage;
  final AppLocalizations Function() _strings;

  /// Трей и уведомления; null — раннер не ответил при запуске ([start]).
  WindowsTray? tray;
  WindowsNotifier? notifier;

  /// Автозапуск; null — раннер не ответил при запуске ([start]): экран настроек показывает отказ.
  WindowsAutostart? autostart;

  /// Запуск был с `--tray` (автозапуск при входе в Windows): окна нет, пока его не открыть из трея.
  bool startedHidden = false;

  StreamSubscription<SettingsChange>? _settingsSub;

  String _lang() => _strings().localeName;

  String? _place(VpnStatus s) =>
      currentPlace(s, (c, city) => account.placeName(c, city, _lang()));

  /// Подписка на события раннера, затем значок, уведомления, автозапуск и закрытие окна. Отказ раннера — строка
  /// `error` с местом: приложение работает и без трея (окно, кнопка главного экрана).
  Future<void> start() async {
    WindowsShellEvents.setUp(this);
    final ShellStart st;
    try {
      st = await host.start();
    } on PlatformException catch (e) {
      log.error(
        'windows shell: the runner did not answer (${e.code}): ${e.message}; no tray, no autostart',
      );
      return;
    }
    startedHidden = st.hidden;
    log.info(
      'windows shell: started ${st.hidden ? 'in the tray without a window ($autostartTrayArgument, autostart at sign-in)' : 'with the window'}',
    );
    final notifier = WindowsNotifier(
      host: host,
      vpn: vpn,
      settings: settings,
      log: log,
      strings: _strings,
      place: _place,
    );
    final tray = WindowsTray(
      host: host,
      vpn: vpn,
      account: account,
      log: log,
      strings: _strings,
      lang: _lang,
      showError: (text) => unawaited(
        notifier.notify(_strings().appTitle, text, what: 'tray command failed'),
      ),
    );
    this.tray = tray;
    this.notifier = notifier;
    final autostart = WindowsAutostart(
      host: host,
      settings: settings,
      log: log,
      executable: st.executable,
    );
    this.autostart = autostart;
    await _sendCloseToTray('start');
    _settingsSub = settings.changes.listen(_onSetting);
    await tray.start();
    notifier.start();
    await autostart.reconcile();
  }

  /// Уведомление «Новая версия» (W4): выпуск, который предложила проверка службы, — один раз на номер сборки (настройка
  /// `update_auto_check` решает [WindowsNotifier]). Уведомлений нет (раннер не ответил) — строка журнала.
  void watchUpdates(UpdateController updates) {
    int? notified;
    void check() {
      final r = updates.release;
      if (!updates.offered || r == null || r.versionCode == notified) return;
      notified = r.versionCode;
      final n = notifier;
      if (n == null) {
        log.warn(
          'windows shell: update ${r.version} is not notified: no tray notifications',
        );
        return;
      }
      unawaited(n.updateAvailable(r.version));
    }

    updates.addListener(check);
    check();
  }

  /// Повреждённая запись службы «Подключать VPN при включении компьютера» (аудит D1): уведомление один раз за запуск
  /// интерфейса и строка у настройки на экране ([bootConnectProblem]). Уведомлений нет — строка журнала.
  final bootConnectProblem = ValueNotifier<BootConnectProblem?>(null);

  void watchBootConnect(PipeVpnBridge service) {
    var notified = false;
    void check() {
      final p = service.bootConnectProblem.value;
      if (p == null) return;
      bootConnectProblem.value = p;
      if (notified) return;
      notified = true;
      final n = notifier;
      final l = _strings();
      final body = p.recovered
          ? l.notifyBootConnectRecoveredBody
          : l.notifyBootConnectResetBody;
      if (n == null) {
        log.warn(
          'windows shell: the damaged connect-at-start record is not notified: no tray notifications',
        );
        return;
      }
      unawaited(
        n.notify(l.notifyBootConnectTitle, body, what: 'bootConnectProblem'),
      );
    }

    service.bootConnectProblem.addListener(check);
    check();
  }

  void _onSetting(SettingsChange c) {
    if (c.key == windowsCloseToTrayKey) {
      unawaited(_sendCloseToTray('the setting'));
    }
    // Язык интерфейса сменился — тексты меню и подсказки тоже.
    if (c.key == 'language') unawaited(tray?.refresh());
  }

  Future<void> _sendCloseToTray(String why) async {
    final on = closeHidesToTray(settings);
    try {
      await host.setCloseToTray(on);
      log.info(
        'windows shell: closing the window '
        '${on ? 'hides it to the tray, the vpn keeps running' : 'quits the app and disconnects the vpn of this user'} '
        '($windowsCloseToTrayKey=$on, $why)',
      );
    } on PlatformException catch (e) {
      log.error(
        'windows shell: close to tray is not set (${e.code}): ${e.message}',
      );
    }
  }

  /// Выход из Tayra («Выйти», конец сессии): автозапуск выключается (autostart.dart).
  Future<void> signedOut() async => autostart?.signedOut();

  @override
  void onTrayCommand(String command) {
    switch (command) {
      case 'toggle':
        final t = tray;
        if (t == null) {
          log.warn(
            'windows shell: tray command before the tray is ready: nothing is done',
          );
        } else {
          unawaited(t.toggle());
        }
      case 'open':
        log.info(
          'windows shell: the window is shown (tray, notification or a second start)',
        );
      case 'quit':
        unawaited(quit('the tray menu «Quit»'));
      case 'close':
        unawaited(quit('the window is closed without the tray'));
      default:
        log.warn('windows shell: unknown tray command "$command"');
    }
  }

  var _quitting = false;

  /// Закрыть приложение ([why] — откуда: пункт трея или закрытие окна без трея): VPN этого пользователя отключается тем
  /// же путём, что кнопкой главного экрана (команда `disconnect` службе), ожидание `disconnected` — не дольше
  /// [quitDisconnectWait], затем раннер закрывает окно и выходит ([WindowsShellHostApi.quit]). Отключить не удалось —
  /// приложение не закрывается: окно показывается с текстом ошибки, строка журнала. VPN другого пользователя Windows не
  /// трогаем. Служба TayraVpn продолжает работать (это служба Windows), «Подключать VPN при включении компьютера» не
  /// меняется.
  Future<void> quit(String why) async {
    if (_quitting) {
      log.info('windows shell: quit ($why) while the app is already quitting');
      return;
    }
    _quitting = true;
    try {
      final action = quitVpnAction(vpn.value, vpn.owner.value);
      switch (action) {
        case QuitVpn.nothing:
          log.info('windows shell: quit ($why): the vpn is not connected');
        case QuitVpn.otherOwner:
          log.info(
            'windows shell: quit ($why): the vpn of this computer is set up by another windows user, it is not '
            'disconnected',
          );
        case QuitVpn.serviceUnavailable:
          log.warn(
            'windows shell: quit ($why): the vpn service is not reachable, nothing to disconnect',
          );
        case QuitVpn.disconnect || QuitVpn.wait:
          final sw = Stopwatch()..start();
          try {
            await _disconnect(action, why);
          } on TimeoutException {
            log.error(
              'windows shell: quit ($why): the vpn is not disconnected in ${quitDisconnectWait.inSeconds} s '
              '(state ${vpn.value.state.name}): the app stays open',
            );
            final l = _strings();
            _quitFailed(
              l.trayQuitDisconnectFailed(
                vpnErrorText(l, 'vpn_service_unavailable'),
              ),
            );
            return;
          } on VpnCommandError catch (e) {
            log.error(
              'windows shell: quit ($why): the vpn is not disconnected (${e.code}): the app stays open',
            );
            final l = _strings();
            _quitFailed(
              l.trayQuitDisconnectFailed(
                errorText(l, code: e.code, message: e.message),
              ),
            );
            return;
          }
          log.info(
            'windows shell: quit ($why): the vpn is disconnected in ${sw.elapsedMilliseconds} ms',
          );
      }
      try {
        await host.quit();
      } on PlatformException catch (e) {
        log.error(
          'windows shell: quit ($why): the runner did not close the app (${e.code}): ${e.message}',
        );
      }
    } finally {
      _quitting = false;
    }
  }

  /// Команда `disconnect` (если служба уже не отключает) и ожидание `disconnected` без удержания kill switch — всё
  /// вместе не дольше [quitDisconnectWait] ([TimeoutException]). Служба ответила отказом снятия фильтров (состояние
  /// `failed` с кодом после команды) — [VpnCommandError] с этим кодом.
  Future<void> _disconnect(QuitVpn action, String why) async {
    final sw = Stopwatch()..start();
    final before = vpn.value;
    final done = Completer<void>();
    void check() {
      final s = vpn.value;
      if (done.isCompleted) return;
      if (s.state == VpnStateKind.disconnected && !isKillSwitchHold(s.hold)) {
        done.complete();
      } else if (!identical(s, before) &&
          s.state == VpnStateKind.failed &&
          s.errorCode != null) {
        done.completeError(
          VpnCommandError(s.errorCode!, 'the vpn service did not disconnect'),
        );
      }
    }

    vpn.addListener(check);
    try {
      if (action == QuitVpn.disconnect) {
        // Строка журнала: служба пишет только «disconnect requested», а кто его попросил — видно здесь.
        log.info('vpn disconnect: quitting the app ($why)');
        await vpn.disconnect().timeout(quitDisconnectWait);
      } else {
        log.info(
          'windows shell: quit ($why): the vpn service is disconnecting already, waiting',
        );
      }
      check();
      await done.future.timeout(quitDisconnectWait - sw.elapsed);
    } finally {
      vpn.removeListener(check);
    }
  }

  /// Отказ отключения перед закрытием: окно — на экран (оно могло быть спрятано в трей), текст ошибки — поверх.
  void _quitFailed(String text) {
    unawaited(
      host.showWindow().catchError(
        (Object e) => log.error('windows shell: the window is not shown', e),
      ),
    );
    showMessage(text);
  }

  @override
  void onHiddenToTray() {
    log.info(
      'windows shell: the window is hidden to the tray; the vpn keeps running',
    );
    final n = notifier;
    if (n == null || !trayNoticeDue(settings)) return;
    final l = _strings();
    unawaited(() async {
      await n.notify(
        l.trayNoticeTitle,
        l.trayNotice,
        what: 'tray notice (once)',
      );
      await settings.set(windowsTrayNoticeShownKey, 'true');
    }());
  }

  @override
  void onNotificationClicked() =>
      log.info('windows shell: notification clicked, the window is shown');

  @override
  void onShellError(String place, String message) =>
      log.error('windows shell: $place: $message');

  void stop() {
    unawaited(_settingsSub?.cancel());
    tray?.stop();
    notifier?.stop();
    WindowsShellEvents.setUp(null);
  }
}
