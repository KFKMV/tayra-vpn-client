import 'dart:async';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../widgets/common.dart';

/// «Устройства» (из «Подписки», рядом с «Устройства: N из M»): устройства аккаунта (`GET /v1/devices`) — имя, тип
/// (значок и подпись по `type` и `wg_protocol`), последняя активность, «сверх лимита». В меню устройства:
/// «Переименовать» (`PATCH /v1/devices/{id}`, и у этого устройства), «Открыть в кабинете» (`/devices/{id}`: ссылка
/// подписки, QR-код, конфиг роутера, настройки) и «Удалить» (`DELETE /v1/devices/{id}`, с подтверждением: место в
/// тарифе освобождается сразу). Это устройство здесь не удаляется — его вход закрывает «Выйти».
///
/// «Добавить устройство» — выбор вида (телевизор, роутер, Windows, Mac, другой телефон или планшет) и подключение в
/// кабинете по одноразовой ссылке (`/devices/new?kind=…`; телефон или планшет — `/devices/new`, вид выбирают там).
/// Вернулись в приложение (вкладка кабинета — TWA или Custom Tab — закрыта, [AppLifecycleState.resumed]) — список
/// перечитывается: добавленное или удалённое в кабинете видно сразу; после кабинета — ещё и «Подписка» (число
/// устройств — с панели).
class DevicesScreen extends StatefulWidget {
  const DevicesScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<DevicesScreen> createState() => _DevicesScreenState();
}

/// Вид нового устройства и путь кабинета, где его подключают (адреса кабинета — контракт, VPN-system web/cabinet).
typedef _AddKind = ({
  String key,
  IconData icon,
  String title,
  String? subtitle,
  String next,
});

enum _DeviceAction { rename, openInCabinet, remove }

class _DevicesScreenState extends State<DevicesScreen>
    with WidgetsBindingObserver {
  List<Device>? _devices;
  String? _error;

  /// Кабинет открыт с этого экрана: при возврате перечитать и «Подписку».
  var _cabinetOpened = false;

  /// Предупреждения о незнакомых значениях — по разу за экран, а не при каждой перерисовке.
  final _warned = <String>{};

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) return;
    // Возврат из кабинета (или из другого приложения): устройства могли добавить, удалить или переименовать там.
    unawaited(_load());
    if (_cabinetOpened) {
      _cabinetOpened = false;
      s.log.info('back from the cabinet: the device list is read again');
      unawaited(_refreshSubscription('returning from the cabinet'));
    }
  }

  Future<void> _load() async {
    if (!mounted) return;
    final l = AppLocalizations.of(context);
    try {
      final list = await a.guard('GET /v1/devices', s.api.devices);
      if (mounted) {
        setState(() {
          _devices = list.devices;
          _error = null;
        });
      }
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
  }

  /// Число устройств в «Подписке» — с панели, а не вычитанием здесь. Отказ — строка в журнале: «Подписка»
  /// перечитается при открытии.
  Future<void> _refreshSubscription(String why) async {
    try {
      await a.refresh();
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      s.log.warn('subscription refresh after $why failed: ${e.code}');
    }
  }

  void _warnOnce(String message) {
    if (_warned.add(message)) s.log.warn(message);
  }

  /// Тип устройства словами; незнакомый (новый тип на панели) — как есть, со строкой в журнале. У клиента WireGuard —
  /// его протокол (`wg_protocol`): AmneziaWG или WireGuard.
  String _type(AppLocalizations l, Device d) => switch (d.type) {
    Device.typeApp => l.devicesTypeApp,
    Device.typeSubscription => l.devicesTypeSubscription,
    Device.typeRouter => l.devicesTypeRouter,
    Device.typeWireguard => switch (d.wgProtocol) {
      'amneziawg' => l.devicesTypeAmneziawg,
      'wireguard' => l.devicesTypeWireguard,
      // Панель присылает протокол у каждого устройства WireGuard; нет поля (панель старше) — подпись типа «WireGuard»
      // без протокола, со строкой в журнале (docs/07, «Запасные пути»).
      null => () {
        _warnOnce('device ${d.id} (wireguard) has no wg_protocol');
        return l.devicesTypeWireguard;
      }(),
      final p => () {
        _warnOnce('unknown wg_protocol "$p" of device ${d.id}');
        return '${l.devicesTypeWireguard} ($p)';
      }(),
    },
    _ => () {
      _warnOnce('unknown device type "${d.type}" in the device list');
      return d.type;
    }(),
  };

  /// Вид устройства по его системе (`client_platform`): телефон, компьютер, телевизор. null — системы нет (прежние
  /// устройства, роутеры, WireGuard) или она незнакома (строка в журнале): тогда показывается только тип.
  String? _kind(AppLocalizations l, Device d) => switch (d.clientPlatform) {
    null => null,
    'android' || 'ios' => l.devicesKindPhone,
    'windows' || 'macos' => l.devicesKindComputer,
    'android_tv' || 'tvos' => l.devicesKindTv,
    final p => () {
      _warnOnce('unknown client_platform "$p" of device ${d.id}');
      return null;
    }(),
  };

  /// Подпись устройства: вид и тип («Телевизор · Ссылка-подписка») или только тип.
  String _label(AppLocalizations l, Device d) {
    final kind = _kind(l, d);
    final type = _type(l, d);
    return kind == null ? type : l.devicesKindWithType(kind, type);
  }

  /// Значок: по виду устройства (телефон, компьютер, телевизор), иначе — по типу; незнакомый тип — общий значок
  /// (подпись — тип как есть, см. [_type]).
  IconData _icon(Device d) => switch (d.clientPlatform) {
    'android' || 'ios' => Icons.smartphone,
    'windows' || 'macos' => Icons.computer,
    'android_tv' || 'tvos' => Icons.tv,
    _ => _typeIcon(d),
  };

  IconData _typeIcon(Device d) => switch (d.type) {
    Device.typeApp => Icons.smartphone,
    Device.typeSubscription => Icons.link,
    Device.typeRouter => Icons.router_outlined,
    Device.typeWireguard => Icons.vpn_key_outlined,
    _ => Icons.devices_other,
  };

  Future<void> _openCabinet(String next) async {
    _cabinetOpened = true;
    await openCabinet(context, s, next: next);
  }

  Future<void> _add() async {
    final l = AppLocalizations.of(context);
    final kinds = <_AddKind>[
      (
        key: 'tv',
        icon: Icons.tv,
        title: l.devicesAddTv,
        subtitle: null,
        next: '/devices/new?kind=tv',
      ),
      (
        key: 'router',
        icon: Icons.router_outlined,
        title: l.devicesAddRouter,
        subtitle: l.devicesAddRouterDescription,
        next: '/devices/new?kind=router',
      ),
      (
        key: 'windows',
        icon: Icons.desktop_windows_outlined,
        title: l.devicesAddWindows,
        subtitle: null,
        next: '/devices/new?kind=windows',
      ),
      (
        key: 'macos',
        icon: Icons.laptop_mac,
        title: l.devicesAddMacos,
        subtitle: null,
        next: '/devices/new?kind=macos',
      ),
      // Телефон или планшет — Android, iPhone или iPad: вид выбирают в кабинете.
      (
        key: 'phone',
        icon: Icons.smartphone,
        title: l.devicesAddPhone,
        subtitle: null,
        next: '/devices/new',
      ),
    ];
    final next = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      builder: (c) => SafeArea(
        child: ListView(
          shrinkWrap: true,
          children: [
            ListTile(
              title: Text(
                l.devicesAddTitle,
                style: Theme.of(c).textTheme.titleMedium,
              ),
              subtitle: Text(l.devicesAddHint),
            ),
            for (final k in kinds)
              ListTile(
                key: Key('add-device-${k.key}'),
                leading: Icon(k.icon),
                title: Text(k.title),
                subtitle: k.subtitle == null ? null : Text(k.subtitle!),
                trailing: const Icon(Icons.open_in_new),
                onTap: () => Navigator.pop(c, k.next),
              ),
          ],
        ),
      ),
    );
    if (next == null || !mounted) return;
    await _openCabinet(next);
  }

  Future<void> _rename(Device d) async {
    final l = AppLocalizations.of(context);
    final name = await showDialog<String>(
      context: context,
      builder: (_) => _RenameDialog(services: s, device: d),
    );
    if (name == null || !mounted) return;
    s.showMessage(l.devicesRenamed(name));
    await _load();
  }

  Future<void> _remove(Device d) async {
    final l = AppLocalizations.of(context);
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(l.devicesRemoveConfirmTitle(d.name)),
        content: Text(l.devicesRemoveConfirmText),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(c, false),
            child: Text(l.actionCancel),
          ),
          FilledButton(
            key: const Key('remove-device-confirm'),
            onPressed: () => Navigator.pop(c, true),
            child: Text(l.devicesRemove),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    final done = await runAction(context, () async {
      await a.removeDevice(d);
      return true;
    });
    if (done != true) return;
    s.showMessage(l.devicesRemoved(d.name));
    await _load();
    await _refreshSubscription('removing a device');
  }

  void _act(Device d, _DeviceAction action) => switch (action) {
    _DeviceAction.rename => unawaited(_rename(d)),
    _DeviceAction.openInCabinet => unawaited(_openCabinet('/devices/${d.id}')),
    _DeviceAction.remove => unawaited(_remove(d)),
  };

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final list = _devices;
    final mine = a.device?.id;
    return Scaffold(
      appBar: AppBar(title: Text(l.devicesTitle)),
      body: RefreshIndicator(
        onRefresh: _load,
        child: ListView(
          padding: screenPadding(context),
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
              child: Text(l.devicesHint),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16),
              child: Align(
                alignment: Alignment.centerLeft,
                child: FilledButton.tonalIcon(
                  key: const Key('add-other-device'),
                  onPressed: _add,
                  icon: const Icon(Icons.add),
                  label: Text(l.devicesAdd),
                ),
              ),
            ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.all(16),
                child: ErrorText(_error!),
              ),
            if (list == null && _error == null)
              const Center(child: CircularProgressIndicator()),
            if (list != null && list.isEmpty)
              Padding(
                padding: const EdgeInsets.all(16),
                child: Text(l.devicesEmpty),
              ),
            for (final d in list ?? const <Device>[])
              ListTile(
                key: Key('device-${d.id}'),
                leading: Icon(_icon(d)),
                title: Text(d.name),
                subtitle: Text(
                  [
                    if (d.id == mine) l.devicesThis,
                    _label(l, d),
                    if (d.lastSeenAt case final seen?)
                      l.commonLastActive(formatDateTime(context, seen))
                    else
                      l.commonNeverActive,
                    if (d.overLimit) l.devicesOverLimit,
                  ].join(' · '),
                ),
                trailing: PopupMenuButton<_DeviceAction>(
                  key: Key('device-menu-${d.id}'),
                  tooltip: l.devicesActions,
                  onSelected: (action) => _act(d, action),
                  itemBuilder: (_) => [
                    PopupMenuItem(
                      key: Key('rename-device-${d.id}'),
                      value: _DeviceAction.rename,
                      child: Text(l.devicesRename),
                    ),
                    // Это устройство настраивается в приложении, а удаляется выходом из аккаунта.
                    if (d.id != mine) ...[
                      PopupMenuItem(
                        key: Key('open-device-${d.id}'),
                        value: _DeviceAction.openInCabinet,
                        child: Text(l.devicesOpenInCabinet),
                      ),
                      PopupMenuItem(
                        key: Key('remove-device-${d.id}'),
                        value: _DeviceAction.remove,
                        child: Text(l.devicesRemove),
                      ),
                    ],
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}

/// «Переименовать»: имя без пробелов по краям; пустое не сохраняется (кнопка недоступна), прежнее — без запроса.
/// Отказ панели (`device_name_invalid` с `max`, `device_not_found`, 429 …) — текстом с кодом внутри диалога: введённое
/// имя не теряется. Возвращает новое имя или null (отмена, имя не изменилось, сессия кончилась).
class _RenameDialog extends StatefulWidget {
  const _RenameDialog({required this.services, required this.device});

  final AppServices services;
  final Device device;

  @override
  State<_RenameDialog> createState() => _RenameDialogState();
}

class _RenameDialogState extends State<_RenameDialog> {
  late final _name = TextEditingController(text: widget.device.name);
  var _busy = false;
  String? _error;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final l = AppLocalizations.of(context);
    final name = _name.text.trim();
    if (name.isEmpty || _busy) return;
    if (name == widget.device.name) {
      Navigator.pop(context);
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.services.account.renameDevice(widget.device, name);
      if (mounted) Navigator.pop(context, name);
    } on SessionLost {
      // Экран входа и сообщение показывает AppServices.sessionLost.
      if (mounted) Navigator.pop(context);
    } on ApiException catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = actionErrorText(l, e);
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(l.devicesRename),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          TextField(
            key: const Key('rename-device-field'),
            controller: _name,
            autofocus: true,
            enabled: !_busy,
            decoration: InputDecoration(labelText: l.devicesRenameTitle),
            onChanged: (_) => setState(() {}),
            onSubmitted: (_) => _save(),
          ),
          if (_error != null) ErrorText(_error!),
        ],
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.pop(context),
          child: Text(l.actionCancel),
        ),
        FilledButton(
          key: const Key('rename-device-save'),
          onPressed: _busy || _name.text.trim().isEmpty ? null : _save,
          child: Text(l.devicesRename),
        ),
      ],
    );
  }
}
