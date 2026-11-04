import 'dart:async';

import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../platform/platform.dart';
import '../update/bot_apk.dart';
import '../update/release_list.dart';
import '../update/update_controller.dart';
import '../version.dart';
import '../widgets/common.dart';

/// Текст отказа обновления с кодом: «… (`update_hash_mismatch`)» (docs/05-errors.md, «Обновления»).
String updateErrorText(AppLocalizations l, UpdateError e) =>
    l.errorWithCode(errorText(l, code: e.code, message: e.code), e.code);

/// Плашка «Доступно обновление X» на главном экране: янтарь с тёмным текстом (контраст 9.3:1 в обеих темах,
/// tayra_theme.dart), под заголовком — 1–2 строки заметок выпуска на языке интерфейса (правило [releaseNotesFor]),
/// справа — кнопка «Обновить». Нажимается вся плашка, и кнопка, — открывает экран обновления. Пока выпуска новее нет —
/// ничего.
class UpdateAvailableBanner extends StatelessWidget {
  const UpdateAvailableBanner({super.key, required this.services});

  final AppServices services;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: services.updates,
    builder: (context, _) {
      final u = services.updates;
      final r = u.release;
      if (!u.offered || r == null) return const SizedBox.shrink();
      final l = AppLocalizations.of(context);
      final scheme = Theme.of(context).colorScheme;
      final fg = scheme.onPrimaryContainer;
      final notes = u.notesFor(l.localeName);
      void open() => Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => UpdateScreen(services: services),
        ),
      );
      return Card(
        key: const Key('update-available'),
        color: scheme.primaryContainer,
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          key: const Key('update-available-tap'),
          onTap: open,
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        l.updateAvailable(r.version),
                        style: Theme.of(context).textTheme.titleSmall
                            ?.copyWith(color: fg),
                      ),
                      if (notes != null) ...[
                        const SizedBox(height: 2),
                        Text(
                          notes.text,
                          key: const Key('update-available-notes'),
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context).textTheme.bodySmall
                              ?.copyWith(color: fg),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                FilledButton(
                  key: const Key('update-available-action'),
                  style: FilledButton.styleFrom(
                    backgroundColor: fg,
                    foregroundColor: scheme.primaryContainer,
                  ),
                  onPressed: open,
                  child: Text(l.updateAction),
                ),
              ],
            ),
          ),
        ),
      );
    },
  );
}

/// Экран обновления: установленная версия, выпуск канала (версия, сборка, дата, размер), состояние проверки и загрузки
/// с прогрессом, «Скачать», «Отменить», «Установить», разрешение «Установка неизвестных приложений» и «Проверить
/// обновления». Под выпуском — «Что нового»: заметки выпуска целиком на языке интерфейса (правило [releaseNotesFor]);
/// заметок нет — только номер версии. Перед «Установить» — пояснение об окне Google Play Защиты (оно не наше: Android
/// показывает его для приложений не из Google Play). Загрузка не удалась ни с одного источника
/// ([UpdateController.deliveryFailed]) — «Не скачивается?» с кнопкой бота: APK в Telegram-боте (bot_apk.dart). Windows
/// ([UpdateController.service]): «Установить» — служба скачивает, сверяет и запускает установщик; пояснение о том, как
/// идёт установка, и предупреждение у беты без подписи.
class UpdateScreen extends StatefulWidget {
  const UpdateScreen({super.key, required this.services, this.check = false});

  final AppServices services;

  /// Проверить сразу при открытии (пункт настроек «Проверить обновления»).
  final bool check;

  @override
  State<UpdateScreen> createState() => _UpdateScreenState();
}

class _UpdateScreenState extends State<UpdateScreen>
    with WidgetsBindingObserver {
  UpdateController get u => widget.services.updates;

  /// Бот не открылся ни одной ссылкой: текст ошибки под кнопкой.
  String? _botError;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    if (widget.check) {
      WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(u.check()));
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  // Возврат из системных настроек: разрешение на установку могли дать.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) unawaited(u.recheckPermission());
  }

  /// «Получить APK в Telegram-боте»: `tg://resolve` (приложение Telegram), не открылось — `https://t.me/<бот>`
  /// (строка журнала о переходе); не открылось ничем — ошибка с кодом под кнопкой.
  Future<void> _openBot() async {
    final s = widget.services;
    final bot = s.config.botUsername;
    final links = botApkLinks(bot, await u.botAbi());
    for (final (i, link) in links.indexed) {
      try {
        await s.platform.openExternal(link);
        s.log.info(
          'update: @$bot opened for the APK (${link.scheme}://, start=${link.queryParameters['start']})',
        );
        if (mounted) setState(() => _botError = null);
        return;
      } on PlatformCommandError catch (e) {
        if (i + 1 < links.length) {
          s.log.warn(
            'update: ${link.scheme}:// for @$bot did not open (${e.code}): trying ${links[i + 1].scheme}://${links[i + 1].host}',
          );
          continue;
        }
        if (mounted) {
          setState(
            () => _botError = actionErrorText(AppLocalizations.of(context), e),
          );
        }
      }
    }
  }

  void _cancel() {
    u.cancel();
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(AppLocalizations.of(context).updateCancelled)),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.updateTitle)),
      body: ListenableBuilder(
        listenable: u,
        builder: (context, _) {
          final r = u.release;
          final f = u.file;
          final e = u.error;
          final checked = u.checkedAt;
          return ListView(
            padding: screenPadding(context, const EdgeInsets.all(24)),
            children: [
              Text(l.settingsVersion(appVersionName, appVersionCode)),
              const SizedBox(height: 16),
              if (u.phase == UpdatePhase.off) ...[
                Text(
                  l.updateNotConfigured,
                  key: const Key('update-off'),
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                Text(l.updateNotConfiguredDescription),
              ] else ...[
                if (r != null && f != null && u.offered) ...[
                  Text(
                    l.updateAvailable(r.version),
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  Text(
                    l.updateRelease(
                      r.version,
                      r.versionCode,
                      formatDate(context, r.published),
                    ),
                  ),
                  Text(
                    l.updateSize(
                      (f.file.sizeBytes / 1048576).toStringAsFixed(1),
                    ),
                  ),
                  ..._notes(context, l),
                  const SizedBox(height: 12),
                ],
                ..._status(context, l, f),
                ..._windowsNotes(context, l),
                if (e != null) ErrorText(updateErrorText(l, e)),
                if (u.needsPermission) ...[
                  Text(l.updatePermission, key: const Key('update-permission')),
                  Align(
                    alignment: Alignment.centerRight,
                    child: TextButton(
                      key: const Key('update-open-settings'),
                      onPressed: u.openInstallSettings,
                      child: Text(l.updateOpenSettings),
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                ..._actions(l),
                ..._bot(context, l),
                if (checked != null) ...[
                  const SizedBox(height: 16),
                  Text(
                    l.updateLastChecked(formatDateTime(context, checked)),
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
              ],
            ],
          );
        },
      ),
    );
  }

  List<Widget> _status(
    BuildContext context,
    AppLocalizations l,
    ChosenFile? f,
  ) => switch (u.phase) {
    UpdatePhase.off || UpdatePhase.available => const [],
    UpdatePhase.idle => [Text(l.updateNotChecked)],
    UpdatePhase.checking => [Text(l.updateChecking)],
    UpdatePhase.upToDate => [
      Text(l.updateUpToDate, key: const Key('update-up-to-date')),
    ],
    UpdatePhase.downloading => [
      Text(
        l.updateDownloading(
          f == null ? 0 : u.received * 100 ~/ f.file.sizeBytes,
        ),
      ),
      const SizedBox(height: 8),
      LinearProgressIndicator(
        key: const Key('update-progress'),
        value: f == null ? null : u.received / f.file.sizeBytes,
      ),
      // Запасной путь виден (правила проекта): основной сервер загрузок не ответил, файл идёт с резервного источника.
      if (u.fromReserve) ...[
        const SizedBox(height: 8),
        Text(
          l.updateFromReserve,
          key: const Key('update-from-reserve'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    ],
    UpdatePhase.verifying => [Text(l.updateVerifying)],
    UpdatePhase.ready => [
      Text(l.updateReady, key: const Key('update-ready')),
      Text(l.updateInstallNote, style: Theme.of(context).textTheme.bodySmall),
      const SizedBox(height: 8),
      // До запуска установки: окно Play Защиты — системное, его не убрать из приложения (docs/07, «Обновления»).
      Text(
        l.updatePlayProtect,
        key: const Key('update-play-protect'),
        style: Theme.of(context).textTheme.bodySmall,
      ),
    ],
    UpdatePhase.installing => [
      Text(
        u.service == null ? l.updateInstalling : l.updateInstallingWindows,
        key: const Key('update-installing'),
      ),
    ],
  };

  /// Windows: до «Установить» — как идёт обновление службой и, у беты без подписи, предупреждение SmartScreen.
  List<Widget> _windowsNotes(BuildContext context, AppLocalizations l) {
    if (u.service == null || u.phase != UpdatePhase.available) {
      return const [];
    }
    return [
      Text(
        l.updateWindowsInstallNote,
        key: const Key('update-windows-note'),
        style: Theme.of(context).textTheme.bodySmall,
      ),
      if (u.authenticode == 'unsigned') ...[
        const SizedBox(height: 8),
        Text(
          l.updateWindowsUnsigned,
          key: const Key('update-windows-unsigned'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
      const SizedBox(height: 8),
    ];
  }

  /// Запасной канал: загрузка не дошла ни до одного источника — APK у Telegram-бота (docs/07, «APK в Telegram-боте»).
  List<Widget> _bot(BuildContext context, AppLocalizations l) {
    if (!u.deliveryFailed || u.phase == UpdatePhase.downloading) {
      return const [];
    }
    final bot = widget.services.config.botUsername;
    return [
      const SizedBox(height: 16),
      Text(
        l.updateBotTitle,
        key: const Key('update-bot-title'),
        style: Theme.of(context).textTheme.titleSmall,
      ),
      const SizedBox(height: 4),
      Text(l.updateBotText('@$bot')),
      const SizedBox(height: 8),
      OutlinedButton(
        key: const Key('update-bot'),
        onPressed: () => unawaited(_openBot()),
        child: Text(l.updateBotOpen),
      ),
      if (_botError != null) ErrorText(_botError!),
    ];
  }

  List<Widget> _notes(BuildContext context, AppLocalizations l) {
    final n = u.notesFor(l.localeName);
    if (n == null) return const [];
    return [
      const SizedBox(height: 12),
      Text(l.updateWhatsNew, style: Theme.of(context).textTheme.titleSmall),
      const SizedBox(height: 4),
      Text(n.text, key: const Key('update-notes')),
    ];
  }

  List<Widget> _actions(AppLocalizations l) {
    Widget button(String key, String text, VoidCallback? onPressed) => Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: FilledButton(
        key: Key(key),
        onPressed: onPressed,
        child: Text(text),
      ),
    );
    return [
      // Windows: «Установить» — служба скачивает, проверяет и запускает установщик одним действием.
      if (u.phase == UpdatePhase.available)
        button(
          'update-download',
          u.service == null ? l.updateDownload : l.updateInstall,
          () => unawaited(u.download()),
        ),
      if (u.phase == UpdatePhase.downloading)
        button('update-cancel', l.actionCancel, _cancel),
      if (u.phase == UpdatePhase.ready)
        button('update-install', l.updateInstall, () => unawaited(u.install())),
      if (const {
        UpdatePhase.idle,
        UpdatePhase.upToDate,
        UpdatePhase.available,
        UpdatePhase.ready,
      }.contains(u.phase))
        OutlinedButton(
          key: const Key('update-check'),
          onPressed: () => unawaited(u.check()),
          child: Text(l.updateCheck),
        ),
    ];
  }
}
