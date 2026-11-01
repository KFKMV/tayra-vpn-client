import 'dart:async';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../account/protocols.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../vpn/vpn_controller.dart';

/// Нижняя панель протоколов (VPN-system docs/19): «Авто» и протоколы нод выбранного места. Профили места — из ленты
/// native-v1 этого устройства, пока её нет — из `GET /v1/servers` (`protocols` у города). Выбор — настройка устройства
/// `protocol` на панели (её видит и кабинет); названия вариантов — из `GET /v1/settings`. У каждого варианта — последний
/// замер службы :vpn и состояние ([protocolHealth]); открытие панели при подключённом VPN — замер по входу на протокол,
/// у текущей ноды (`VpnController.probeAll`; docs/07, «Бюджет замеров»), итоги приходят по мере замеров. У «Авто» — текущий вариант. Отказ сохранения — текстом
/// внутри панели (снекбар под ней не виден); с `Retry-After` (429) варианты недоступны до этого срока, и это сказано.
Future<void> showProtocolSheet(BuildContext context, AppServices s) =>
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => ProtocolSheet(services: s),
    );

class ProtocolSheet extends StatefulWidget {
  const ProtocolSheet({super.key, required this.services});

  final AppServices services;

  @override
  State<ProtocolSheet> createState() => _ProtocolSheetState();
}

class _ProtocolSheetState extends State<ProtocolSheet> {
  var _busy = false;

  /// Текст последнего отказа сохранения — внутри панели.
  String? _error;

  /// До этого времени выбор недоступен (Retry-After ответа 429).
  DateTime? _retryAt;
  Timer? _retryTimer;

  AppServices get s => widget.services;

  @override
  void dispose() {
    _retryTimer?.cancel();
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    // Замер протоколов при открытии панели (VPN-system docs/19; по входу на протокол — бюджет замеров, docs/07); не
    // подключено — служба покажет последние замеры.
    if (!s.platform.features.probes) {
      // Служба Windows замеряет варианты только при подключении: панель показывает их последнее состояние.
      s.log.info(
        'protocol panel: no probe on request on ${s.platform.features.name}: the last states are shown',
      );
      return;
    }
    s.vpn.probeAll().catchError((Object e) {
      s.log.warn('protocol panel: probe request failed: $e');
    });
  }

  String _healthText(AppLocalizations l, ProtocolHealth h) => switch (h.kind) {
    ProtocolHealthKind.working => l.protocolsWorking(h.millis!),
    ProtocolHealthKind.notResponding => l.protocolsNotResponding,
    ProtocolHealthKind.unavailable => l.protocolsUnavailable,
    ProtocolHealthKind.notChecked => l.protocolsNotChecked,
  };

  Set<String> _profiles() {
    final exit = s.account.deviceInfo?.exit;
    final feed = s.account.feed;
    if (feed != null) {
      return feedProfiles(feed, country: exit?.country, city: exit?.city);
    }
    final servers = s.account.servers;
    if (servers != null) {
      return serverProfiles(servers, country: exit?.country, city: exit?.city);
    }
    return const {};
  }

  Future<void> _choose(String value) async {
    final l = AppLocalizations.of(context);
    final nav = Navigator.of(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    final DeviceSettingsChange ch;
    try {
      ch = await s.account.updateSettings({'protocol': value});
    } on SessionLost {
      if (mounted) nav.pop();
      return;
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        // Ошибки настроек называют настройки заголовками описания с панели, а не ключами.
        _error = apiErrorText(l, e, settingTitle: s.account.settingTitle);
        _blockUntilRetry(e.retryAfter);
      });
      return;
    }
    if (!mounted) return;
    setState(() => _busy = false);
    if (ch.switchedOff.isNotEmpty) {
      // Заголовок настройки из описания; описания нет — ключ (как на экране настроек устройства).
      final titles = ch.switchedOff.map((k) => s.account.settingTitle(k) ?? k);
      s.showMessage(l.settingsAlsoSwitchedOff(titles.join(', ')));
    }
    nav.pop();
    // Лента с новыми отметками choice_protocol; не пришла — прежняя остаётся, причина — в журнале.
    try {
      await s.account.refreshFeed();
    } on ApiException catch (e) {
      s.log.warn('feed refresh after the protocol change failed: ${e.code}');
    }
  }

  /// Retry-After: выбор недоступен до срока, по сроку — снова доступен (таймер), текст ошибки остаётся до нового выбора.
  void _blockUntilRetry(Duration? after) {
    _retryTimer?.cancel();
    if (after == null || after <= Duration.zero) {
      _retryAt = null;
      return;
    }
    _retryAt = DateTime.now().add(after);
    s.log.info(
      'protocol panel: the panel asks to wait ${after.inSeconds} s before the next change',
    );
    _retryTimer = Timer(after, () {
      if (mounted) setState(() => _retryAt = null);
    });
  }

  @override
  Widget build(BuildContext context) => ValueListenableBuilder<VpnStatus>(
    valueListenable: s.vpn,
    builder: (context, status, _) => _build(context, status),
  );

  Widget _build(BuildContext context, VpnStatus status) {
    final l = AppLocalizations.of(context);
    final current = s.account.protocol;
    final now = currentVariant(status);
    final spec = s.account.specs?.settings
        .where((x) => x.key == 'protocol')
        .firstOrNull;
    final choices = protocolChoices(
      spec?.values ?? const [],
      _profiles(),
      current: current,
    );
    return SafeArea(
      child: ListView(
        shrinkWrap: true,
        children: [
          ListTile(
            title: Text(
              l.protocolsTitle,
              style: Theme.of(context).textTheme.titleLarge,
            ),
            subtitle: Text(
              current == protocolAuto
                  ? l.protocolsAutoHint
                  : l.protocolsPinnedHint,
            ),
          ),
          for (final v in choices)
            ListTile(
              key: Key('protocol-$v'),
              enabled: !_busy && _retryAt == null,
              title: Text(
                v == protocolAuto ? l.protocolAuto : s.account.protocolTitle(v),
              ),
              subtitle: v == protocolAuto
                  ? (now == null
                        ? null
                        : Text(
                            l.protocolsAutoNow(now.profileLabel),
                            key: const Key('protocol-auto-now'),
                          ))
                  : Text(
                      _healthText(l, protocolHealth(status.variants, v)),
                      key: Key('protocol-health-$v'),
                    ),
              selected: v == current,
              trailing: v == current ? const Icon(Icons.check) : null,
              onTap: v == current ? null : () => _choose(v),
            ),
          if (_busy)
            Padding(
              key: const Key('protocol-saving'),
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
              child: Row(
                children: [
                  const SizedBox.square(
                    dimension: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  ),
                  const SizedBox(width: 12),
                  Text(l.protocolsSaving),
                ],
              ),
            ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
              child: Text(
                [
                  _error!,
                  if (_retryAt case final at?)
                    l.protocolsRetryIn(
                      at.difference(DateTime.now()).inSeconds.clamp(1, 1 << 30),
                    ),
                ].join(' '),
                key: const Key('protocol-error'),
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          if (choices.length == 1)
            Padding(
              padding: const EdgeInsets.all(16),
              child: Text(l.protocolsNone, key: const Key('protocols-none')),
            ),
        ],
      ),
    );
  }
}
