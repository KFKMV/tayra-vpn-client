import 'package:flutter/material.dart';

import '../../l10n/app_localizations.dart';

/// Выбор в окне «Сохранить изменения?» ([askUnsavedChanges]).
enum UnsavedChoice { save, discard, cancel }

/// Окно «Сохранить изменения?» с кнопками «Сохранить», «Не сохранять», «Отмена». Закрыто мимо кнопок (касание вне окна,
/// «Назад») — то же, что «Отмена»: экран остаётся с введённым.
Future<UnsavedChoice> askUnsavedChanges(BuildContext context) async {
  final l = AppLocalizations.of(context);
  final choice = await showDialog<UnsavedChoice>(
    context: context,
    builder: (c) => AlertDialog(
      key: const Key('unsaved-dialog'),
      title: Text(l.unsavedTitle),
      content: Text(l.unsavedBody),
      actions: [
        TextButton(
          key: const Key('unsaved-cancel'),
          onPressed: () => Navigator.pop(c, UnsavedChoice.cancel),
          child: Text(l.actionCancel),
        ),
        TextButton(
          key: const Key('unsaved-discard'),
          onPressed: () => Navigator.pop(c, UnsavedChoice.discard),
          child: Text(l.unsavedDiscard),
        ),
        FilledButton(
          key: const Key('unsaved-save'),
          onPressed: () => Navigator.pop(c, UnsavedChoice.save),
          child: Text(l.actionSave),
        ),
      ],
    ),
  );
  return choice ?? UnsavedChoice.cancel;
}

/// Общий механизм экранов редактирования с кнопкой «Сохранить» (полевой отчёт 0.1.7: без нажатия малозаметной
/// «Сохранить» вверху справа изменения молча терялись при возврате; docs/07, «Несохранённые изменения»).
///
/// Пока [dirty], «Назад» — стрелка в заголовке, системный жест или кнопка — экран не закрывает, а спрашивает
/// [askUnsavedChanges]: «Сохранить» — [onSave] (тот же путь, что у кнопки «Сохранить»: при успехе он сам закрывает экран,
/// при отказе панели экран остаётся с введённым и ошибкой внизу); «Не сохранять» — экран закрывается без сохранения
/// (результат маршрута — null, как при возврате без изменений); «Отмена» — экран остаётся. [busy] — сохранение уже
/// идёт: «Назад» ждёт его итога и ничего не спрашивает. Без изменений «Назад» закрывает экран, как обычно.
class UnsavedChangesGuard extends StatelessWidget {
  const UnsavedChangesGuard({
    super.key,
    required this.dirty,
    required this.onSave,
    required this.child,
    this.busy = false,
  });

  final bool dirty;
  final bool busy;
  final Future<void> Function() onSave;
  final Widget child;

  @override
  Widget build(BuildContext context) => PopScope<Object?>(
    canPop: !dirty && !busy,
    onPopInvokedWithResult: (didPop, _) async {
      if (didPop || busy) return;
      final choice = await askUnsavedChanges(context);
      if (!context.mounted) return;
      switch (choice) {
        case UnsavedChoice.save:
          await onSave();
        case UnsavedChoice.discard:
          // Navigator.pop не спрашивает PopScope: экран закрывается, введённое не сохраняется — выбор пользователя.
          Navigator.of(context).pop();
        case UnsavedChoice.cancel:
          break;
      }
    },
    child: child,
  );
}
