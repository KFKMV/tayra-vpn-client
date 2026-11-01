import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../app.dart';
import '../platform/platform.dart';
import '../widgets/common.dart';
import '../widgets/unsaved_changes.dart';

/// Выбор приложений для настройки устройства `apps` (VPN-system docs/04, «Приложения»): установленные приложения с
/// названием, значком и пакетом (PlatformBridge.installedApps), поиск по названию и пакету, отметки. «Сохранить» отдаёт
/// список пакетов целиком (как его принимает `PATCH /v1/devices/{id}/settings`) в [save]: сохранено — экран закрывается
/// с true; отказ панели — экран остаётся с отметками, ошибка — внизу экрана (полевой отчёт 0.1.7). «Назад» с
/// несохранёнными отметками — «Сохранить изменения?» (UnsavedChangesGuard); без изменений или «Не сохранять» — null.
///
/// По умолчанию видны приложения со значком в списке приложений телефона, кроме системных; «Показать системные»
/// добавляет системные и приложения без значка. Отмеченные видны всегда, даже если отбор их скрывает. Записи списка,
/// которых на телефоне нет (удалено, введено в кабинете), остаются отмеченными с пометкой — снять отметку может только
/// пользователь. Самого приложения в списке установленных нет (оно всегда в VPN — TayraVpnService.appsFor); если оно
/// уже есть в сохранённом списке, оно показано с этим пояснением.
///
/// [choices] — из каких приложений можно выбирать (например, «Скрыть VPN от приложений» при «Выбранные приложения мимо
/// VPN» — только из «Приложения мимо VPN», правило панели `within`): видны только они и уже отмеченные, «Показать
/// системные» не нужен; [choicesHint] — почему так, над списком. null — выбирать можно из всех.
class AppPickerScreen extends StatefulWidget {
  const AppPickerScreen({
    super.key,
    required this.services,
    required this.spec,
    required this.selected,
    required this.save,
    this.emptySwitchesOff,
    this.choices,
    this.choicesHint,
  });

  final AppServices services;
  final SettingSpec spec;
  final List<String> selected;

  /// Сохраняет выбранное (PATCH панели); true — сохранено.
  final Future<bool> Function(List<String> selected) save;

  /// Пакеты, из которых можно выбирать; null — из всех установленных.
  final List<String>? choices;

  /// Почему выбор ограничен [choices] — подсказка над списком; null — подсказки нет.
  final String? choicesHint;

  /// Включённый переключатель «Только выбранные …», который выключится, если список сохранят пустым (панель выключает
  /// его сама — `switched_off`): подсказка над списком, сохранить пустой список можно. null — подсказки нет.
  final String? emptySwitchesOff;

  @override
  State<AppPickerScreen> createState() => _AppPickerScreenState();
}

class _AppPickerScreenState extends State<AppPickerScreen> {
  /// Размер значка в логических пикселях; в PNG — с учётом плотности экрана.
  static const _iconDp = 40.0;

  late final List<String> _selected = [...widget.selected];
  final _query = TextEditingController();
  final _icons = <String, Future<Uint8List?>>{};
  InstalledApps? _apps;
  String? _error;
  var _showSystem = false;
  var _iconErrorLogged = false;
  var _saving = false;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  @override
  void dispose() {
    _query.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final apps = await s.platform.installedApps();
      if (!mounted) return;
      setState(() {
        _apps = apps;
        _error = null;
      });
    } on PlatformCommandError catch (e) {
      // AndroidPlatform уже записал причину в журнал; здесь — текст по коду и «Попробовать снова».
      if (!mounted) return;
      setState(() => _error = actionErrorText(AppLocalizations.of(context), e));
    }
  }

  Future<Uint8List?> _icon(String pkg, double ratio) => _icons.putIfAbsent(
    pkg,
    () => s.platform.appIcon(pkg, (_iconDp * ratio).round()),
  );

  /// PNG значка не раскодировался: общий значок, в журнал — один раз за экран (имя пакета — данные пользователя).
  void _iconFailed(Object e) {
    if (_iconErrorLogged) return;
    _iconErrorLogged = true;
    s.log.warn('app icon is not decodable ($e): a generic icon is shown');
  }

  void _toggle(String pkg, bool on) => setState(() {
    if (on) {
      if (!_selected.contains(pkg)) _selected.add(pkg);
    } else {
      _selected.remove(pkg);
    }
  });

  /// Отметки не те, что при открытии (порядок не важен).
  bool get _dirty =>
      _selected.length != widget.selected.length ||
      !_selected.toSet().containsAll(widget.selected);

  Future<void> _submit() async {
    setState(() => _saving = true);
    final ok = await widget.save([..._selected]);
    if (!mounted) return;
    setState(() => _saving = false);
    if (ok) Navigator.pop(context, true);
  }

  bool _matches(String text) {
    final q = _query.text.trim().toLowerCase();
    return q.isEmpty || text.toLowerCase().contains(q);
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final max = widget.spec.maxItems;
    final full = max != null && _selected.length >= max;
    final apps = _apps;
    return UnsavedChangesGuard(
      dirty: _dirty,
      busy: _saving,
      onSave: _submit,
      child: Scaffold(
        appBar: AppBar(
          title: Text(widget.spec.title),
          actions: [
            TextButton(
              key: const Key('apps-save'),
              onPressed: apps == null || _saving ? null : _submit,
              child: Text(l.actionSave),
            ),
          ],
        ),
        body: switch ((apps, _error)) {
          (_, final String error) => ListView(
            padding: screenPadding(context, const EdgeInsets.all(16)),
            children: [
              ErrorText(error),
              OutlinedButton(
                key: const Key('apps-retry'),
                onPressed: () {
                  setState(() => _error = null);
                  unawaited(_load());
                },
                child: Text(l.actionRetry),
              ),
            ],
          ),
          (null, _) => const Center(child: CircularProgressIndicator()),
          (final InstalledApps apps, _) => _list(context, l, apps, full),
        },
      ),
    );
  }

  Widget _list(
    BuildContext context,
    AppLocalizations l,
    InstalledApps apps,
    bool full,
  ) {
    final theme = Theme.of(context);
    final small = theme.textTheme.bodySmall?.copyWith(
      color: theme.colorScheme.onSurfaceVariant,
    );
    final ratio = MediaQuery.devicePixelRatioOf(context);
    final installed = {for (final a in apps.apps) a.packageName};
    // Отмеченные записи, которых нет среди установленных: показываются первыми и всегда (их не скрывает отбор).
    final missing = [
      for (final p in _selected)
        if (!installed.contains(p) && _matches(p)) p,
    ];
    final choices = widget.choices;
    final shown = [
      for (final a in apps.apps)
        if ((_selected.contains(a.packageName) ||
                (choices != null
                    ? choices.contains(a.packageName)
                    : _showSystem || (!a.system && a.launcher))) &&
            (_matches(a.label) || _matches(a.packageName)))
          a,
    ];
    final max = widget.spec.maxItems;
    final header = <Widget>[
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
        child: Text(widget.spec.description, style: small),
      ),
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
        child: TextField(
          key: const Key('apps-search'),
          controller: _query,
          decoration: InputDecoration(
            prefixIcon: const Icon(Icons.search),
            hintText: l.appPickerSearch,
          ),
          onChanged: (_) => setState(() {}),
        ),
      ),
      if (choices == null)
        SwitchListTile(
          key: const Key('apps-show-system'),
          title: Text(l.appPickerShowSystem),
          subtitle: Text(l.appPickerShowSystemHint, style: small),
          value: _showSystem,
          onChanged: (v) => setState(() => _showSystem = v),
        ),
      if (widget.choicesHint case final hint?)
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
          child: Text(hint, key: const Key('apps-choices-hint'), style: small),
        ),
      Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16),
        child: Text(
          l.appPickerSelected(_selected.length),
          key: const Key('apps-count'),
          style: theme.textTheme.titleSmall,
        ),
      ),
      if (widget.emptySwitchesOff case final title?)
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
          child: Text(
            l.deviceSettingsEmptySwitchesOff(title),
            key: const Key('apps-empty-switches-off'),
            style: small,
          ),
        ),
      if (full && max != null)
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
          child: Text(l.appPickerLimit(max), style: small),
        ),
      const Divider(),
      if (missing.isEmpty && shown.isEmpty)
        Padding(
          padding: const EdgeInsets.all(16),
          child: Text(l.appPickerEmpty),
        ),
    ];
    return ListView.builder(
      padding: screenPadding(context),
      itemCount: header.length + missing.length + shown.length,
      itemBuilder: (context, i) {
        if (i < header.length) return header[i];
        i -= header.length;
        if (i < missing.length) {
          final p = missing[i];
          return CheckboxListTile(
            key: Key('app-$p'),
            value: true,
            secondary: const Icon(Icons.apps_outlined, size: _iconDp),
            title: Text(p),
            subtitle: Text(
              p == apps.ownPackage ? l.appPickerOwnApp : l.appPickerNotOnDevice,
              style: small,
            ),
            onChanged: (v) => _toggle(p, v ?? false),
          );
        }
        final a = shown[i - missing.length];
        final on = _selected.contains(a.packageName);
        return CheckboxListTile(
          key: Key('app-${a.packageName}'),
          value: on,
          secondary: SizedBox.square(
            dimension: _iconDp,
            child: FutureBuilder<Uint8List?>(
              future: _icon(a.packageName, ratio),
              builder: (context, snap) => switch (snap.data) {
                final bytes? => Image.memory(
                  bytes,
                  gaplessPlayback: true,
                  errorBuilder: (_, e, _) {
                    _iconFailed(e);
                    return const Icon(Icons.android, size: _iconDp);
                  },
                ),
                null => const Icon(Icons.android, size: _iconDp),
              },
            ),
          ),
          title: Text(a.label),
          subtitle: Text(a.packageName, style: small),
          onChanged: !on && full
              ? null
              : (v) => _toggle(a.packageName, v ?? false),
        );
      },
    );
  }
}
