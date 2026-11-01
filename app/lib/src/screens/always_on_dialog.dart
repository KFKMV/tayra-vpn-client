import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';

/// Локальная настройка «Пауза вместо отключения» (local_settings.dart; docs/07, «Постоянная VPN: пауза и
/// предупреждение Android»).
const alwaysOnPauseKey = 'vpn_always_on_pause';

/// Ответ на предупреждение перед «Отключить» при постоянной VPN.
enum AlwaysOnChoice {
  /// Открыть системные настройки VPN (выключить «Постоянную VPN»); VPN остаётся включённым.
  openSettings,

  /// Отключить всё равно: Android покажет «Нет подключения к постоянной VPN».
  disconnect,

  /// Отмена (и закрытие окна мимо кнопок): VPN остаётся включённым.
  cancel,
}

/// Предупреждение перед «Отключить», когда для Tayra в Android включена постоянная VPN, а «Пауза вместо отключения»
/// выключена: после отключения Android покажет своё предупреждение. Кнопки — «Открыть настройки VPN», «Всё равно
/// отключить», «Отмена».
Future<AlwaysOnChoice> showAlwaysOnDisconnectDialog(
  BuildContext context,
) async {
  final l = AppLocalizations.of(context);
  final choice = await showDialog<AlwaysOnChoice>(
    context: context,
    builder: (context) => AlertDialog(
      key: const Key('always-on-dialog'),
      title: Text(l.homeAlwaysOnTitle),
      content: SingleChildScrollView(child: Text(l.homeAlwaysOnText)),
      actions: [
        TextButton(
          key: const Key('always-on-cancel'),
          onPressed: () => Navigator.of(context).pop(AlwaysOnChoice.cancel),
          child: Text(l.actionCancel),
        ),
        TextButton(
          key: const Key('always-on-disconnect'),
          onPressed: () => Navigator.of(context).pop(AlwaysOnChoice.disconnect),
          child: Text(l.homeAlwaysOnDisconnect),
        ),
        FilledButton(
          key: const Key('always-on-settings'),
          onPressed: () =>
              Navigator.of(context).pop(AlwaysOnChoice.openSettings),
          child: Text(l.leakOpenSettings),
        ),
      ],
    ),
  );
  // Окно закрыто мимо кнопок (назад, касание вне окна) — это «Отмена»: VPN не отключается.
  return choice ?? AlwaysOnChoice.cancel;
}

/// Отключать ли VPN по «Отключить» (docs/07, «Постоянная VPN: пауза и предупреждение Android»). «Пауза вместо
/// отключения» включена — да: служба сама ставит VPN на паузу при постоянной VPN, предупреждения Android нет. Выключена и
/// постоянная VPN включена — сначала [showAlwaysOnDisconnectDialog]. Состояние постоянной VPN неизвестно (служба не
/// ответила) — отключить без окна, строка в журнале. Каждое решение — в журнал.
Future<bool> confirmDisconnect(BuildContext context, AppServices s) async {
  // Постоянной VPN Android на этой платформе нет (Windows): предупреждать не о чем.
  if (!s.platform.features.alwaysOnVpn) return true;
  if (s.settings.toggle(alwaysOnPauseKey)) return true;
  final LeakProtection st;
  try {
    st = await s.vpn.leakProtection();
  } on VpnCommandError catch (e) {
    s.log.warn(
      'disconnect: the always-on vpn state is unknown (${e.code}): disconnecting without the warning',
    );
    return true;
  }
  if (!st.alwaysOn) return true;
  if (!context.mounted) {
    s.log.warn(
      'disconnect cancelled: the screen was closed before the always-on warning',
    );
    return false;
  }
  s.log.info(
    'disconnect under always-on vpn (lockdown=${st.lockdown}) with the pause off: warning shown',
  );
  final choice = await showAlwaysOnDisconnectDialog(context);
  s.log.info('always-on warning answered: ${choice.name}');
  switch (choice) {
    case AlwaysOnChoice.disconnect:
      return true;
    case AlwaysOnChoice.cancel:
      return false;
    case AlwaysOnChoice.openSettings:
      if (context.mounted) {
        await runAction(context, s.platform.openVpnSettings);
      }
      return false;
  }
}

/// Строка паузы под кнопкой (служба держит интерфейс VPN без туннеля, AlwaysOnHold.kt): трафик напрямую или
/// заблокирован. Не пауза — null.
String? pausedLine(AppLocalizations l, VpnStatus status) {
  final h = status.hold;
  if (h == null ||
      h.reason != 'pause' ||
      status.state != VpnStateKind.disconnected) {
    return null;
  }
  return h.mode == 'blocked' ? l.homePausedBlocked : l.homePausedDirect;
}

/// Подсказка на паузе при постоянной VPN: пока «Постоянная VPN» Android у Tayra, другие VPN-приложения не запустятся
/// (Android не даёт им `prepare`); замена — «Подключаться при включении телефона» ([connectOnBoot] — она уже включена:
/// постоянная VPN её только дублирует, это не ошибка). Кнопка рядом открывает настройки VPN Android; не открылись —
/// текст с путём вручную (`vpn_settings_unavailable`, runAction) и строка в журнале.
String alwaysOnHint(AppLocalizations l, {required bool connectOnBoot}) =>
    connectOnBoot ? l.homeAlwaysOnHintAutoOn : l.homeAlwaysOnHint;
