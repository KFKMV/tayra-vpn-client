import 'dart:async';

import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../licenses.dart';
import '../platform/windows/autostart.dart';
import '../platform/windows/windows_shell_api.g.dart';
import '../settings/local_settings.dart';
import '../theme/tayra_theme.dart';
import '../version.dart';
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
/// приложения на этом устройстве (local_settings.dart: «Подключаться при включении телефона» — на Windows «Подключать
/// VPN при включении компьютера», на Windows ещё запуск при входе в Windows, трей и уведомления; тема, язык, срок
/// хранения журналов), обновления (канал, автоматическая проверка, «Проверить
/// обновления»; в сборке без ключей списка — пометка «Обновления не настроены в этой сборке»), «О приложении» (версия), «Лицензии», «Исходный код» этой версии (GPL-3.0) и выход.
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

  LocalSettingsStore get _settings => widget.services.settings;

  /// Записи автозапуска нет в памяти: оболочки Windows нет ([AppServices.desktop]).
  final _noRunEntry = ValueNotifier<RunEntry?>(null);

  @override
  void initState() {
    super.initState();
    _sub = _settings.changes.listen((_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _noRunEntry.dispose();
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

  /// Windows (W3): запуск при входе в Windows, закрытие окна в трей и уведомления (docs/07, «Трей, автозапуск и
  /// уведомления Windows»). Каждая — переключатель с описанием и значением по умолчанию.
  List<Widget> _desktop(AppLocalizations l) {
    final auto = widget.services.desktop?.autostart;
    SwitchListTile toggle(String key, String title, String description) =>
        SwitchListTile(
          key: Key(key),
          title: Text(title),
          subtitle: Text(description),
          value: _settings.toggle(key),
          onChanged: (v) => _set(key, '$v'),
        );
    return [
      ValueListenableBuilder<RunEntry?>(
        valueListenable: auto?.entry ?? _noRunEntry,
        builder: (context, entry, _) => SwitchListTile(
          key: const Key(windowsAutostartKey),
          title: Text(l.settingsAutostart),
          subtitle: Text(
            [
              l.settingsAutostartDescription,
              if (_settings.toggle(windowsAutostartKey) &&
                  (entry?.disabledByUser ?? false))
                l.settingsAutostartDisabledByUser,
            ].join('\n'),
          ),
          isThreeLine: true,
          value: _settings.toggle(windowsAutostartKey),
          onChanged: (v) => _setAutostart(v),
        ),
      ),
      toggle(
        windowsCloseToTrayKey,
        l.settingsCloseToTray,
        l.settingsCloseToTrayDescription,
      ),
    ];
  }

  /// Раздел «Уведомления» (Windows, W3): уведомления Windows о VPN — каждое переключателем. Уведомления аккаунта
  /// (Telegram и почта) — в «Аккаунте», это другой канал.
  List<Widget> _notifications(AppLocalizations l) {
    SwitchListTile toggle(String key, String title, String description) =>
        SwitchListTile(
          key: Key(key),
          title: Text(title),
          subtitle: Text(description),
          value: _settings.toggle(key),
          onChanged: (v) => _set(key, '$v'),
        );
    return [
      _header(l.settingsNotifications),
      toggle(
        notifyConnectedKey,
        l.settingsNotifyConnected,
        l.settingsNotifyConnectedDescription,
      ),
      toggle(
        notifyLostKey,
        l.settingsNotifyLost,
        l.settingsNotifyLostDescription,
      ),
      toggle(
        notifyKillSwitchKey,
        l.settingsNotifyKillSwitch,
        l.settingsNotifyKillSwitchDescription,
      ),
      toggle(
        notifyReconnectedKey,
        l.settingsNotifyReconnected,
        l.settingsNotifyReconnectedDescription,
      ),
      const Divider(),
    ];
  }

  /// «Запускать Tayra при входе в Windows»: сначала запись `Run`, затем настройка (autostart.dart). Оболочки нет (раннер
  /// не ответил при запуске) или запись не удалась — текст с кодом, настройка не меняется.
  Future<void> _setAutostart(bool on) async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    final auto = widget.services.desktop?.autostart;
    try {
      if (auto == null) {
        throw AutostartError(
          AutostartError.unavailable,
          'the windows shell of the app is not running',
        );
      }
      await auto.setEnabled(on);
    } on AutostartError catch (e) {
      widget.services.log.warn(
        'windows autostart: the setting is not changed (${e.code}): ${e.message}',
      );
      messenger.showSnackBar(
        SnackBar(
          content: Text(errorText(l, code: e.code, message: e.message)),
        ),
      );
    }
  }

  /// Подзаголовок «Подключать VPN при включении компьютера» на Windows: другой пользователь — почему недоступно; служба
  /// нашла свою запись повреждённой (аудит D1) — что произошло, цветом ошибки; иначе — только заголовок.
  Widget? _connectOnBootWindowsNote(AppLocalizations l, bool other) {
    if (other) return Text(l.vpnConnectOnBootOtherOwner);
    final problem = widget.services.desktop?.bootConnectProblem.value;
    if (problem == null) return null;
    return Text(
      problem.recovered
          ? l.notifyBootConnectRecoveredBody
          : l.notifyBootConnectResetBody,
      key: const Key('connect-on-boot-problem'),
      style: TextStyle(color: Theme.of(context).colorScheme.error),
    );
  }

  /// Заголовок раздела настроек: «Подключение», «Приложение», «Уведомления», «Обновления», «Аккаунт и поддержка».
  Widget _header(String title) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 16, 16, 4),
    child: Text(
      title,
      style: Theme.of(context).textTheme.titleSmall?.copyWith(
        color: accentText(Theme.of(context).colorScheme),
        fontWeight: FontWeight.w600,
      ),
    ),
  );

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
          _header(l.settingsSectionAccount),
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
          const Divider(),
          _header(l.settingsSectionConnection),
          // Замена «Постоянной VPN» Android, которая не мешает другим VPN (docs/07, «Подключение при включении телефона»).
          // На Windows — «Подключать VPN при включении компьютера»: та же настройка уходит службе (boot.connect), служба
          // подключает VPN сама; её меняет только владелец устройства (у другого пользователя Windows — недоступна).
          if (f.connectOnBoot) ...[
            ValueListenableBuilder<VpnOwner>(
              valueListenable: s.vpn.owner,
              builder: (context, owner, _) {
                final other = owner == VpnOwner.other;
                return SwitchListTile(
                  key: const Key(connectOnBootKey),
                  title: Text(
                    f.desktopShell
                        ? l.vpnConnectOnBootWindows
                        : l.vpnConnectOnBoot,
                  ),
                  // Windows — только заголовок (решение владельца 03.11.2026: название говорит само за себя; как это
                  // работает — docs/07 и docs/08); у другого пользователя Windows — почему переключатель недоступен.
                  subtitle: f.desktopShell
                      ? _connectOnBootWindowsNote(l, other)
                      : Text(l.vpnConnectOnBootDescription),
                  isThreeLine: !f.desktopShell,
                  value: _settings.toggle(connectOnBootKey),
                  onChanged: other ? null : (v) => _set(connectOnBootKey, '$v'),
                );
              },
            ),
          ],
          // Постоянная VPN Android; на Windows утечки закрывает kill switch службы (docs/08, «Kill switch»).
          if (f.alwaysOnVpn)
            ListTile(
              key: const Key('open-leak-protection'),
              leading: const Icon(Icons.shield_outlined),
              title: Text(l.settingsLeakProtection),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => LeakProtectionScreen(services: s)),
            ),
          if (f.batterySettings)
            ListTile(
              key: const Key('open-background'),
              leading: const Icon(Icons.battery_saver_outlined),
              title: Text(l.settingsBackground),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => BackgroundScreen(services: s)),
            ),
          // «Проверка подключения» — проверки системы и службы Android; на Windows её пока нет, и строки там нет (решение
          // владельца 03.11.2026: серая строка «пока нет» — лишняя).
          if (f.connectionCheck)
            ListTile(
              key: const Key('open-connection-check'),
              leading: const Icon(Icons.network_check),
              title: Text(l.checkOpen),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => ConnectionCheckScreen(services: s)),
            ),
          const Divider(),
          _header(l.settingsSectionApp),
          if (f.desktopShell) ..._desktop(l),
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
          if (f.desktopShell) ..._notifications(l),
          _header(l.settingsSectionUpdates),
          // Обновления: Android — APK по подписанному списку; Windows — их делает служба (W4). Подключение VPN после
          // обновления на Windows — не настройка: служба возвращает VPN по сохранённому намерению сама.
          if (s.updates.enabled) ...[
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
            if (f.apkUpdates)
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
            // Только версия: VPN-движки и их версии на экране не показываются (решение владельца 03.11.2026) — они в
            // журнале службы (`vpn service created: … engines=[…]`).
            subtitle: Text(l.settingsVersion(appVersionName, appVersionCode)),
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
              () => s.platform.openExternal(
                sourceCodeUrl(
                  appVersionName,
                  windows: s.platform.features.desktopShell,
                ),
              ),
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
