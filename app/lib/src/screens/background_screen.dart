import 'dart:async';

import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../platform/platform.dart';
import '../settings/local_settings.dart';
import '../widgets/common.dart';

/// Ключ настройки «Проверять подключение во сне» (local_settings.dart, docs/07, «Doze и батарея»).
const checksWhileAsleepKey = 'vpn_checks_while_asleep';

/// Локальная настройка «Проверять, что блокирует подключение» (local_settings.dart; служба — BlockChecks.kt).
const blockChecksKey = 'vpn_block_checks';

/// «Работа в фоне» (план #91, Ф1-1; docs/07, «Doze и батарея»): включена ли для Tayra оптимизация батареи, объяснение и
/// кнопка системного окна «Разрешить работу в фоне?» (только по нажатию, после объяснения), на Samsung — путь к спискам
/// «Приложения в режиме сна», и настройка «Проверять подключение во сне». Состояние перечитывается, когда пользователь
/// возвращается из системных настроек.
class BackgroundScreen extends StatefulWidget {
  const BackgroundScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<BackgroundScreen> createState() => _BackgroundScreenState();
}

class _BackgroundScreenState extends State<BackgroundScreen>
    with WidgetsBindingObserver {
  late final StreamSubscription<SettingsChange> _sub;

  /// null — ещё не прочитано или Android не ответил ([_failed]).
  BatteryStatus? _status;
  bool _failed = false;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _sub = s.settings.changes.listen((_) {
      if (mounted) setState(() {});
    });
    unawaited(_load());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    unawaited(_sub.cancel());
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // Вернулись из системного окна или настроек — состояние могло измениться.
    if (state == AppLifecycleState.resumed) unawaited(_load());
  }

  Future<void> _load() async {
    try {
      final st = await s.platform.batteryStatus();
      if (!mounted) return;
      setState(() {
        _status = st;
        _failed = false;
      });
    } on PlatformCommandError catch (e) {
      // Причина — в журнале (platform.dart); на экране — «не удалось узнать».
      s.log.warn('background screen: battery state unknown (${e.code})');
      if (mounted) setState(() => _failed = true);
    }
  }

  Future<void> _allow() async {
    s.log.info('background screen: battery optimization request by the user');
    await runAction(context, s.platform.requestIgnoreBatteryOptimizations);
  }

  Future<void> _openSettings() async {
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    final opened = await runAction(context, s.platform.openBatterySettings);
    // Samsung, а экран батареи Samsung не открылся — открыты сведения о приложении: это видно (явный запасной путь).
    if (opened == 'app_details' && (_status?.samsung ?? false)) {
      messenger.showSnackBar(
        SnackBar(content: Text(l.batteryOpenedAppDetails)),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final st = _status;
    final optimized = st != null && !st.ignoringOptimizations;
    return Scaffold(
      appBar: AppBar(title: Text(l.batteryTitle)),
      body: ListView(
        padding: screenPadding(
          context,
          const EdgeInsets.symmetric(vertical: 8),
        ),
        children: [
          ListTile(
            key: const Key('battery-state'),
            leading: Icon(
              st == null
                  ? Icons.help_outline
                  : optimized
                  ? Icons.battery_alert
                  : Icons.battery_full,
            ),
            title: Text(
              st == null
                  ? (_failed ? l.batteryUnknown : '…')
                  : optimized
                  ? l.batteryOptimized
                  : l.batteryNotOptimized,
            ),
          ),
          if (st?.powerSaveMode ?? false)
            ListTile(
              key: const Key('battery-power-save'),
              leading: const Icon(Icons.energy_savings_leaf_outlined),
              title: Text(l.batteryPowerSave),
            ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Text(l.batteryIntro),
          ),
          if (optimized) ...[
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: Text(l.batteryAllowExplain),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: FilledButton(
                key: const Key('battery-allow'),
                onPressed: _allow,
                child: Text(l.batteryAllow),
              ),
            ),
          ],
          if (st?.samsung ?? false) ...[
            const Divider(),
            ListTile(
              title: Text(l.batterySamsungTitle),
              subtitle: Text(l.batterySamsungSteps),
              isThreeLine: true,
            ),
          ],
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: OutlinedButton(
              key: const Key('battery-open-settings'),
              onPressed: _openSettings,
              child: Text(l.batteryOpenSettings),
            ),
          ),
          const Divider(),
          SwitchListTile(
            key: const Key(checksWhileAsleepKey),
            title: Text(l.vpnChecksWhileAsleep),
            subtitle: Text(l.vpnChecksWhileAsleepDescription),
            value: s.settings.toggle(checksWhileAsleepKey),
            onChanged: (v) => s.settings.set(checksWhileAsleepKey, '$v'),
          ),
          SwitchListTile(
            key: const Key(blockChecksKey),
            title: Text(l.vpnBlockChecks),
            subtitle: Text(l.vpnBlockChecksDescription),
            value: s.settings.toggle(blockChecksKey),
            onChanged: (v) => s.settings.set(blockChecksKey, '$v'),
          ),
        ],
      ),
    );
  }
}
