import 'dart:async';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import '../widgets/other_owner_card.dart';
import 'subscription_screen.dart';

/// После входа, пока у телефона нет устройства `app`: пробный период (один на устройство — `ANDROID_ID`), затем
/// устройство — новое с именем модели или прежнее после переустановки (новый токен, место в лимите не тратится;
/// VPN-system #91 S7, S8). Отказы 402, 409, 403 и лимит пробных с сети — текстом по коду и кнопкой действия.
class SetupScreen extends StatefulWidget {
  const SetupScreen({
    super.key,
    required this.services,
    required this.onSignOut,
  });

  final AppServices services;
  final Future<void> Function() onSignOut;

  @override
  State<SetupScreen> createState() => _SetupScreenState();
}

class _SetupScreenState extends State<SetupScreen> {
  final _name = TextEditingController();
  var _loading = true;
  var _busy = false;
  String? _loadError;
  ApiException? _error;
  List<Device> _existing = const [];

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _loadError = null;
    });
    try {
      await a.refresh();
      final id = a.identity;
      if (_name.text.isEmpty && id != null) _name.text = id.model;
      if (a.active) _existing = await a.appDevices();
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) {
        _loadError = actionErrorText(AppLocalizations.of(context), e);
      }
    }
    if (mounted) setState(() => _loading = false);
  }

  Future<void> _act(Future<void> Function() f) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await f();
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _trial() async {
    final l = AppLocalizations.of(context);
    await _act(() async {
      await a.startTrial(lang: l.localeName);
      final until = a.subscription?.expiresAt;
      if (mounted && until != null) {
        s.showMessage(l.setupTrialStarted(formatDate(context, until)));
      }
      _existing = await a.appDevices();
    });
  }

  Future<void> _linkTelegram() async {
    await runAction(context, () async {
      final link = await a.guard(
        'POST /v1/me/telegram/link',
        s.api.telegramLink,
      );
      await s.platform.openExternal(link.url);
    });
  }

  Future<void> _reuse(Device d) async {
    final l = AppLocalizations.of(context);
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(l.setupReuseConfirmTitle(d.name)),
        content: Text(l.setupReuseConfirmText),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(c, false),
            child: Text(l.actionCancel),
          ),
          FilledButton(
            key: const Key('reuse-confirm'),
            onPressed: () => Navigator.pop(c, true),
            child: Text(l.setupReuse),
          ),
        ],
      ),
    );
    if (ok == true) await _act(() => a.reuseDevice(d));
  }

  void _plans() => Navigator.of(context).push(
    MaterialPageRoute<void>(builder: (_) => SubscriptionScreen(services: s)),
  );

  /// Текст «почему пробного периода нет» по `trial.reason`; незнакомая причина — с кодом и строкой в журнале.
  String _trialReason(AppLocalizations l, String? reason) => switch (reason) {
    'used' => l.errorsTrialAlreadyUsed,
    'mailbox_used' => l.errorsTrialMailboxUsed,
    'telegram_used' => l.errorsTrialTelegramUsed,
    'device_used' => l.errorsTrialDeviceUsed,
    'vpn_blocked' => l.errorsVpnSuspended,
    _ => () {
      s.log.warn('unknown trial reason "$reason"');
      return l.setupTrialUnavailable(reason ?? '');
    }(),
  };

  /// Действие к отказу: что пользователь может сделать сам.
  List<Widget> _errorActions(AppLocalizations l, ApiException e) =>
      switch (e.code) {
        'trial_network_limit' => [
          Text(l.setupLinkTelegramHint),
          OutlinedButton(
            key: const Key('link-telegram'),
            onPressed: _linkTelegram,
            child: Text(l.actionLinkTelegram),
          ),
        ],
        'device_limit_reached' => [
          OutlinedButton(
            key: const Key('manage-devices'),
            onPressed: () => openCabinet(context, s, next: '/devices'),
            child: Text(l.actionManageDevices),
          ),
        ],
        'subscription_required' ||
        'trial_already_used' ||
        'trial_mailbox_used' ||
        'trial_telegram_used' ||
        'trial_device_used' => [
          OutlinedButton(onPressed: _plans, child: Text(l.actionChoosePlan)),
        ],
        'vpn_suspended' => [
          if (a.config?.supportContact case final c?)
            OutlinedButton(
              onPressed: () =>
                  runAction(context, () => s.platform.openExternal(c.url)),
              child: Text(l.actionContactSupport),
            ),
        ],
        _ => const [],
      };

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final sub = a.subscription;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.setupTitle),
        actions: [
          IconButton(
            key: const Key('sign-out'),
            tooltip: l.settingsSignOut,
            icon: const Icon(Icons.logout),
            onPressed: _busy ? null : widget.onSignOut,
          ),
        ],
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ValueListenableBuilder(
              valueListenable: s.vpn.owner,
              builder: (context, owner, _) => ListView(
                padding: screenPadding(context, const EdgeInsets.all(24)),
                children: [
                  UpdateBanner(services: s),
                  // Windows: VPN компьютера уже настроил другой пользователь Windows — устройство и пробный период здесь не
                  // заводятся (одно устройство на компьютер, docs/08, «Владелец устройства и другие пользователи Windows»).
                  if (owner == VpnOwner.other)
                    OtherOwnerCard(services: s)
                  else if (_loadError != null) ...[
                    ErrorText(_loadError!),
                    OutlinedButton(
                      onPressed: _load,
                      child: Text(l.actionRetry),
                    ),
                  ] else if (a.vpnBlocked)
                    NoticeCard(text: l.errorsVpnSuspended, critical: true)
                  else if (sub != null && !sub.active) ...[
                    Text(
                      sub.status == SubscriptionView.statusExpired
                          ? l.setupExpired
                          : l.setupNoSubscription,
                      key: const Key('no-subscription'),
                    ),
                    const SizedBox(height: 16),
                    if (sub.trial.available)
                      FilledButton(
                        key: const Key('start-trial'),
                        onPressed: _busy ? null : _trial,
                        child: Text(l.setupStartTrial),
                      )
                    else
                      Text(
                        _trialReason(l, sub.trial.reason),
                        key: const Key('trial-reason'),
                      ),
                    const SizedBox(height: 8),
                    OutlinedButton(
                      key: const Key('choose-plan'),
                      onPressed: _plans,
                      child: Text(l.actionChoosePlan),
                    ),
                  ] else ...[
                    Text(
                      l.setupDeviceTitle,
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      key: const Key('device-name'),
                      controller: _name,
                      maxLength: 64,
                      decoration: InputDecoration(
                        labelText: l.setupDeviceNameLabel,
                        helperText: l.setupDeviceNameHint,
                      ),
                    ),
                    const SizedBox(height: 8),
                    FilledButton(
                      key: const Key('add-device'),
                      onPressed: _busy
                          ? null
                          : () => _act(() => a.addDevice(_name.text.trim())),
                      child: Text(
                        _existing.isEmpty ? l.setupAddDevice : l.setupNewDevice,
                      ),
                    ),
                    if (_existing.isNotEmpty) ...[
                      const SizedBox(height: 24),
                      Text(
                        l.setupExistingTitle,
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                      const SizedBox(height: 4),
                      Text(l.setupExistingHint),
                      for (final d in _existing)
                        // Кнопка — под именем и датой, а не справа: справа она сжимала текст в узкий столбик
                        // («Последня / я активно / сть», полевой скриншот 30.10.2026).
                        Card(
                          key: Key('existing-${d.id}'),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              ListTile(
                                leading: const Icon(Icons.smartphone),
                                title: Text(d.name),
                                subtitle: Text(
                                  d.lastSeenAt == null
                                      ? l.commonNeverActive
                                      : l.commonLastActive(
                                          formatDateTime(
                                            context,
                                            d.lastSeenAt!,
                                          ),
                                        ),
                                ),
                              ),
                              Padding(
                                padding: const EdgeInsetsDirectional.only(
                                  end: 8,
                                  bottom: 4,
                                ),
                                child: Align(
                                  alignment: AlignmentDirectional.centerEnd,
                                  child: TextButton(
                                    onPressed: _busy ? null : () => _reuse(d),
                                    child: Text(l.setupReuse),
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ],
                  if (_error != null) ...[
                    ErrorText(actionErrorText(l, _error!)),
                    ..._errorActions(l, _error!),
                  ],
                ],
              ),
            ),
    );
  }
}
