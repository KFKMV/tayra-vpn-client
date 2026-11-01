import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';

/// Локальная настройка-отметка: пояснение уже показано и принято (local_settings.dart, docs/07-configuration.md).
const vpnPermissionIntroShownKey = 'vpn_permission_intro_shown';

/// Пояснение перед системным окном Android «Запрос на подключение … чтобы отслеживать трафик» (VpnService.prepare):
/// это стандартное разрешение для любого VPN-приложения, мы трафик не просматриваем, нажмите «ОК». Показывается один
/// раз — до первого запроса разрешения и только если системное окно действительно будет
/// (`VpnController.vpnPermissionNeeded`); «Продолжить» записывает отметку [vpnPermissionIntroShownKey].
///
/// Вызывать перед каждым `VpnController.connect` (там запрос разрешения): true — продолжать подключение, false —
/// пользователь отказался (окно закрыто, «Отмена»): подключение не начинать, отметка не пишется, пояснение покажется в
/// следующий раз. Разрешение уже выдано или отметка уже есть — true сразу, без окна. Отказ проверки разрешения —
/// [VpnCommandError] вызывающему (экран показывает текст по коду). Всё — строкой в журнале.
Future<bool> showVpnPermissionIntroIfNeeded(
  BuildContext context,
  AppServices services,
) async {
  final log = services.log;
  if (services.settings.toggle(vpnPermissionIntroShownKey)) return true;
  if (!await services.vpn.vpnPermissionNeeded()) {
    log.info('vpn permission intro skipped: the permission is already granted');
    return true;
  }
  if (!context.mounted) {
    log.warn(
      'vpn permission intro not shown: the screen is closed, not connecting',
    );
    return false;
  }
  log.info('vpn permission intro shown before the first permission request');
  final ok = await showDialog<bool>(
    context: context,
    builder: (_) => const VpnPermissionIntro(),
  );
  if (ok != true) {
    log.info('vpn permission intro dismissed: not connecting');
    return false;
  }
  await services.settings.set(vpnPermissionIntroShownKey, 'true');
  return true;
}

/// Окно пояснения: заголовок, текст, «Отмена» и «Продолжить» (возвращает true).
class VpnPermissionIntro extends StatelessWidget {
  const VpnPermissionIntro({super.key});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return AlertDialog(
      key: const Key('vpn-permission-intro'),
      icon: const Icon(Icons.vpn_key_outlined),
      title: Text(l.vpnPermissionIntroTitle),
      content: SingleChildScrollView(child: Text(l.vpnPermissionIntroBody)),
      actions: [
        TextButton(
          key: const Key('vpn-permission-intro-cancel'),
          onPressed: () => Navigator.pop(context, false),
          child: Text(l.actionCancel),
        ),
        FilledButton(
          key: const Key('vpn-permission-intro-continue'),
          onPressed: () => Navigator.pop(context, true),
          child: Text(l.actionContinue),
        ),
      ],
    );
  }
}
