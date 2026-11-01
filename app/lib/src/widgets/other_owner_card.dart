import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../vpn/vpn_controller.dart';
import 'common.dart';

/// Windows: VPN этого компьютера настроил другой пользователь Windows (docs/08, «Владелец устройства и другие
/// пользователи Windows»). Обычно — только пояснение: управлять VPN может владелец. Исключение (решение владельца
/// 01.11.2026): kill switch держит без туннеля (`kill_switch: holding`) — VPN владельца оставил компьютер без интернета,
/// и здесь доступна «Отключить» с пояснением: служба снимает блокировку (строкой своего журнала), интернет работает без
/// VPN, владелец подключит VPN снова. Не на Windows и у владельца — ничего.
class OtherOwnerCard extends StatefulWidget {
  const OtherOwnerCard({super.key, required this.services});

  final AppServices services;

  @override
  State<OtherOwnerCard> createState() => _OtherOwnerCardState();
}

class _OtherOwnerCardState extends State<OtherOwnerCard> {
  var _busy = false;

  AppServices get s => widget.services;

  Future<void> _disconnect() async {
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    setState(() => _busy = true);
    s.log.info(
      'disconnect by a windows user who is not the device owner: the kill switch holds without a tunnel',
    );
    try {
      await s.vpn.disconnect();
    } on VpnCommandError catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(vpnErrorText(l, e.code))));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return ListenableBuilder(
      listenable: Listenable.merge([s.vpn, s.vpn.owner]),
      builder: (context, _) {
        if (s.vpn.owner.value != VpnOwner.other) return const SizedBox.shrink();
        if (s.vpn.value.hold?.reason != killSwitchHoldReason) {
          return NoticeCard(
            key: const Key('vpn-other-owner'),
            text: l.homeVpnOtherOwner,
            critical: true,
          );
        }
        return NoticeCard(
          key: const Key('vpn-other-owner-holding'),
          text: l.homeVpnOtherOwnerHolding,
          critical: true,
          action: l.vpnDisconnect,
          onAction: _busy ? null : _disconnect,
        );
      },
    );
  }
}
