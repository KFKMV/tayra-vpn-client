import 'dart:async';

import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../licenses.dart';
import '../settings/local_settings.dart';
import '../version.dart';
import '../vpn/engines_text.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import 'account_screen.dart';
import 'background_screen.dart';
import 'connection_check_screen.dart';
import 'device_settings_screen.dart';
import 'leak_protection_screen.dart';
import 'license_screen.dart';
import 'support_screen.dart';
import 'update_screen.dart';

/// Настройки: переходы к настройкам устройства с панели (`GET /v1/settings`), аккаунту, поддержке, «Защите от утечек»,
/// «Проверке подключения» и
/// «Работе в фоне» (батарея, «Проверять подключение во сне»), затем настройки
/// приложения на этом устройстве (local_settings.dart: «Подключаться при включении телефона», тема, язык, срок
/// хранения журналов), обновления (канал, автоматическая проверка, «Проверить
/// обновления»; в сборке без ключей списка — пометка «Обновления не настроены в этой сборке»), «О приложении» (версия и
/// VPN-движки), «Лицензии», «Исходный код» этой версии (GPL-3.0) и выход.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    required this.services,
    required this.onSignOut,
  });

  final AppServices services;
  final Future<void> Function() onSignOut;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  late final StreamSubscription<SettingsChange> _sub;

  /// VPN-движки от службы (раздел «О приложении»); null — ответа ещё нет или он не пришёл ([_enginesError]).
  List<VpnEngine>? _engines;

  /// Код отказа ответа о движках: `core_unavailable` — ядро не загрузилось, остальное — служба не отвечает.
  String? _enginesError;

  LocalSettingsStore get _settings => widget.services.settings;

  @override
  void initState() {
    super.initState();
    _sub = _settings.changes.listen((_) {
      if (mounted) setState(() {});
    });
    unawaited(_loadEngines());
  }

  Future<void> _loadEngines() async {
    try {
      final e = await widget.services.vpn.engines();
      if (mounted) setState(() => _engines = e);
    } on VpnCommandError catch (e) {
      // Причина — в журнале (vpn_controller.dart и служба); на экране — «неизвестно» или «не загрузились».
      widget.services.log.warn(
        'settings: vpn engines are not known (${e.code}): shown as unknown',
      );
      if (mounted) setState(() => _enginesError = e.code);
    }
  }

  String? _enginesLine(AppLocalizations l) {
    final e = _engines;
    if (e != null) return enginesText(l, e);
    return switch (_enginesError) {
      null => null,
      'core_unavailable' => l.settingsEnginesCoreFailed,
      _ => l.settingsEnginesUnknown,
    };
  }

  @override
  void dispose() {
    unawaited(_sub.cancel());
    super.dispose();
  }

  Future<void> _set(String key, String value) async {
    final change = await _settings.set(key, value);
    if (!mounted || change.switchedOff.isEmpty) return;
    // Взаимоисключение видно пользователю: «Также выключено: …».
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          AppLocalizations.of(context)
              .settingsAlsoSwitchedOff(change.switchedOff.join(', ')),
        ),
      ),
    );
  }

  List<Widget> _choice(
    String key,
    String title,
    String description,
    Map<String, String> options,
  ) {
    final current = _settings.value(key);
    return [
      ListTile(title: Text(title), subtitle: Text(description)),
      for (final o in options.entries)
        ListTile(
          key: Key('$key-${o.key}'),
          title: Text(o.value),
          selected: current == o.key,
          trailing: current == o.key ? const Icon(Icons.check) : null,
          onTap: () => _set(key, o.key),
        ),
      const Divider(),
    ];
  }

  void _push(Widget Function() page) =>
      Navigator.of(context)
          .push(MaterialPageRoute<void>(builder: (_) => page()));

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final s = widget.services;
    final f = s.platform.features;
    return Scaffold(
      appBar: AppBar(title: Text(l.settingsTitle)),
      body: ListView(
        padding: screenPadding(context),
        children: [
          if (s.account.device != null)
            ListTile(
              key: const Key('open-device-settings'),
              leading: const Icon(Icons.tune),
              title: Text(l.settingsDeviceSettings),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => DeviceSettingsScreen(services: s)),
            ),
          ListTile(
            key: const Key('open-account'),
            leading: const Icon(Icons.person_outline),
            title: Text(l.settingsAccount),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => _push(() => AccountScreen(services: s)),
          ),
          // Личный кабинет уже вошедшим (одноразовая ссылка, начальная страница кабинета): оплата, устройства, роутеры
          // и телевизоры, настройки аккаунта.
          ListTile(
            key: const Key('open-cabinet'),
            leading: const Icon(Icons.dashboard_outlined),
            title: Text(l.settingsCabinet),
            subtitle: Text(l.settingsCabinetDescription),
            trailing: const Icon(Icons.open_in_new),
            onTap: () => openCabinet(context, s),
          ),
          ListTile(
            key: const Key('open-support'),
            leading: const Icon(Icons.support_agent),
            title: Text(l.settingsSupport),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => _push(() => SupportScreen(services: s)),
          ),
          // Постоянная VPN Android; на Windows утечки закрывает kill switch службы (docs/08, «Kill switch»).
          if (f.alwaysOnVpn)
            ListTile(
              key: const Key('open-leak-protection'),
              leading: const Icon(Icons.shield_outlined),
              title: Text(l.settingsLeakProtection),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => LeakProtectionScreen(services: s)),
            ),
          ListTile(
            key: const Key('open-connection-check'),
            leading: const Icon(Icons.network_check),
            title: Text(l.checkOpen),
            // Проверки «Проверки подключения» — системы и службы Android; на Windows — в плане (недоступно с причиной).
            subtitle: f.connectionCheck ? null : Text(l.settingsNotOnWindows),
            enabled: f.connectionCheck,
            trailing: f.connectionCheck
                ? const Icon(Icons.chevron_right)
                : null,
            onTap: () => _push(() => ConnectionCheckScreen(services: s)),
          ),
          if (f.batterySettings)
            ListTile(
              key: const Key('open-background'),
              leading: const Icon(Icons.battery_saver_outlined),
              title: Text(l.settingsBackground),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => BackgroundScreen(services: s)),
            ),
          const Divider(),
          // Замена «Постоянной VPN» Android, которая не мешает другим VPN (docs/07, «Подключение при включении телефона»).
          // На Windows подключение при входе в Windows — в плане: переключателя нет.
          if (f.connectOnBoot) ...[
            SwitchListTile(
              key: const Key(connectOnBootKey),
              title: Text(l.vpnConnectOnBoot),
              subtitle: Text(l.vpnConnectOnBootDescription),
              isThreeLine: true,
              value: _settings.toggle(connectOnBootKey),
              onChanged: (v) => _set(connectOnBootKey, '$v'),
            ),
            const Divider(),
          ],
          ..._choice(
            'theme_mode',
            l.settingsTheme,
            l.settingsThemeDescription,
            {
              'system': l.themeSystem,
              'light': l.themeLight,
              'dark': l.themeDark,
            },
          ),
          // Названия языков — самоназваниями, без перевода (VPN-system docs/14).
          ..._choice(
            'language',
            l.settingsLanguage,
            l.settingsLanguageDescription,
            {'system': l.languageSystem, 'en': 'English', 'ru': 'Русский'},
          ),
          // Обновления Windows — подписанный updater (W4): до него — пункт с причиной.
          if (!f.apkUpdates)
            ListTile(
              key: const Key('check-updates'),
              leading: const Icon(Icons.system_update),
              title: Text(l.updateCheck),
              subtitle: Text(l.settingsNotOnWindows),
              enabled: false,
            )
          else if (s.updates.config.enabled) ...[
            ..._choice(
              'update_channel',
              l.updateChannel,
              l.updateChannelDescription,
              {'stable': l.updateChannelStable, 'beta': l.updateChannelBeta},
            ),
            SwitchListTile(
              key: const Key('update_auto_check'),
              title: Text(l.updateAutoCheck),
              subtitle: Text(l.updateAutoCheckDescription),
              value: _settings.toggle('update_auto_check'),
              onChanged: (v) => _set('update_auto_check', '$v'),
            ),
            SwitchListTile(
              key: const Key('update_reconnect_vpn'),
              title: Text(l.updateReconnectVpn),
              subtitle: Text(l.updateReconnectVpnDescription),
              value: _settings.toggle('update_reconnect_vpn'),
              onChanged: (v) => _set('update_reconnect_vpn', '$v'),
            ),
            ListTile(
              key: const Key('check-updates'),
              leading: const Icon(Icons.system_update),
              title: Text(l.updateCheck),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => UpdateScreen(services: s, check: true)),
            ),
          ] else
            ListTile(
              key: const Key('check-updates'),
              leading: const Icon(Icons.system_update),
              title: Text(l.updateCheck),
              subtitle: Text(l.updateNotConfigured),
              enabled: false,
            ),
          const Divider(),
          ListTile(
            key: const Key('settings-about'),
            title: Text(l.settingsAbout),
            subtitle: Text(
              [
                l.settingsVersion(appVersionName, appVersionCode),
                ?_enginesLine(l),
              ].join('\n'),
            ),
            isThreeLine: _enginesLine(l) != null,
          ),
          // Лицензия приложения — GPL-3.0 (docs/04-build-and-release.md, «Лицензии в приложении»): свой экран с текстом,
          // лицензии компонентов — ссылкой на нём.
          ListTile(
            key: const Key('settings-licenses'),
            leading: const Icon(Icons.gavel_outlined),
            title: Text(l.settingsLicenses),
            subtitle: Text(l.settingsLicensesDescription),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => LicenseScreen(log: widget.services.log),
              ),
            ),
          ),
          // Исходный код этой версии — тег выпуска в публичном репозитории (GPL-3.0 §6d), во внешнем браузере; нет
          // приложения, чтобы открыть, — понятная ошибка (runAction, `browser_unavailable`).
          ListTile(
            key: const Key('settings-source-code'),
            leading: const Icon(Icons.code),
            title: Text(l.settingsSourceCode),
            subtitle: Text(l.settingsSourceCodeDescription(appVersionName)),
            trailing: const Icon(Icons.open_in_new),
            onTap: () => runAction(
              context,
              () => s.platform.openExternal(sourceCodeUrl(appVersionName)),
            ),
          ),
          ListTile(
            key: const Key('sign-out'),
            leading: const Icon(Icons.logout),
            title: Text(l.settingsSignOut),
            onTap: () async {
              final nav = Navigator.of(context);
              await widget.onSignOut();
              nav.popUntil((r) => r.isFirst);
            },
          ),
        ],
      ),
    );
  }
}
