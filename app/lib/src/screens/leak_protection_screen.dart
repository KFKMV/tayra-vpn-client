import 'dart:async';

import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import 'always_on_dialog.dart';

/// «Защита от утечек» (план #91, Ф1-10; docs/07, «Защита от утечек»): что Android сообщает о постоянной VPN и
/// «Блокировать соединения без VPN» для Tayra (`VpnService.isAlwaysOn`, `isLockdownEnabled` — их спрашивает служба
/// :vpn), чего он не сообщает, что Tayra делает сама, и кнопка в системные настройки VPN с инструкцией. Включить
/// постоянную VPN приложение не может — только пользователь в настройках Android. Состояние перечитывается при
/// возвращении из настроек. Здесь же — «Пауза вместо отключения» (docs/07, «Постоянная VPN: пауза и предупреждение
/// Android»): что делает «Отключить», когда постоянная VPN включена.
class LeakProtectionScreen extends StatefulWidget {
  const LeakProtectionScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<LeakProtectionScreen> createState() => _LeakProtectionScreenState();
}

class _LeakProtectionScreenState extends State<LeakProtectionScreen>
    with WidgetsBindingObserver {
  /// null — ещё не прочитано или служба не ответила ([_failed]).
  LeakProtection? _state;
  bool _failed = false;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_load());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) unawaited(_load());
  }

  Future<void> _load() async {
    try {
      final st = await s.vpn.leakProtection();
      s.log.info(
        'leak protection: always_on=${st.alwaysOn} lockdown=${st.lockdown}',
      );
      if (!mounted) return;
      setState(() {
        _state = st;
        _failed = false;
      });
    } on VpnCommandError catch (e) {
      // Причина — в журнале (vpn_controller.dart и служба); на экране — «неизвестно».
      s.log.warn('leak protection state unknown (${e.code})');
      if (mounted) setState(() => _failed = true);
    }
  }

  String _value(AppLocalizations l, bool? on) => switch (on) {
    null => l.leakUnknown,
    true => l.leakOn,
    false => l.leakOff,
  };

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final st = _state;
    final known = st != null;
    return Scaffold(
      appBar: AppBar(title: Text(l.leakTitle)),
      body: ListView(
        padding: screenPadding(
          context,
          const EdgeInsets.symmetric(vertical: 8),
        ),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Text(l.leakIntro),
          ),
          ListTile(
            key: const Key('leak-always-on'),
            leading: Icon(
              st?.alwaysOn ?? false
                  ? Icons.verified_user
                  : Icons.shield_outlined,
            ),
            title: Text(l.leakAlwaysOn),
            trailing: Text(known || _failed ? _value(l, st?.alwaysOn) : '…'),
          ),
          ListTile(
            key: const Key('leak-lockdown'),
            leading: Icon(
              st?.lockdown ?? false ? Icons.block : Icons.public_outlined,
            ),
            title: Text(l.leakLockdown),
            subtitle: st != null && !st.alwaysOn
                ? Text(l.leakLockdownNeedsAlwaysOn)
                : null,
            trailing: Text(known || _failed ? _value(l, st?.lockdown) : '…'),
          ),
          if (_failed)
            ListTile(
              key: const Key('leak-unknown'),
              leading: const Icon(Icons.help_outline),
              title: Text(l.leakStateUnknown),
            ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: FilledButton(
              key: const Key('leak-open-vpn-settings'),
              onPressed: () => runAction(context, s.platform.openVpnSettings),
              child: Text(l.leakOpenSettings),
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Text(l.leakSteps),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Text(l.leakLockdownWarning),
          ),
          SwitchListTile(
            key: const Key(alwaysOnPauseKey),
            title: Text(l.leakAlwaysOnPause),
            subtitle: Text(l.leakAlwaysOnPauseDescription),
            isThreeLine: true,
            value: s.settings.toggle(alwaysOnPauseKey),
            onChanged: (v) async {
              await s.settings.set(alwaysOnPauseKey, '$v');
              if (mounted) setState(() {});
            },
          ),
          const Divider(),
          ListTile(
            title: Text(l.leakTayraDoesTitle),
            subtitle: Text(l.leakTayraDoes),
            isThreeLine: true,
          ),
          ListTile(
            title: Text(l.leakUnknowableTitle),
            subtitle: Text(l.leakUnknowable),
            isThreeLine: true,
          ),
        ],
      ),
    );
  }
}
