import 'package:flutter/material.dart';
import 'package:intl/intl.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../platform/platform.dart';

/// Дата на языке интерфейса («24 окт. 2026 г.»), местное время.
String formatDate(BuildContext context, DateTime t) =>
    DateFormat.yMMMd(AppLocalizations.of(context).localeName)
        .format(t.toLocal());

/// Дата и время на языке интерфейса.
String formatDateTime(BuildContext context, DateTime t) =>
    DateFormat.yMMMd(AppLocalizations.of(context).localeName)
        .add_Hm()
        .format(t.toLocal());

/// Текст любой ошибки действия для пользователя: код API, платформы или настройки — по docs/05-errors.md.
/// [settingTitle] — названия настроек вместо ключей в ошибках настроек (см. errorText).
String actionErrorText(
  AppLocalizations l,
  Object e, {
  SettingTitle? settingTitle,
}) => switch (e) {
  ApiException() => apiErrorText(l, e, settingTitle: settingTitle),
  PlatformCommandError(:final code, :final message) => errorText(
    l,
    code: code,
    message: message,
  ),
  _ => l.errorWithCode('$e', 'internal'),
};

/// Выполняет действие экрана: ошибка — сообщением внизу экрана с текстом по коду; конец сессии — ничего (экран входа
/// и сообщение показывает AppServices.sessionLost). Ошибки, кроме известных, идут дальше — в журнал необработанных.
/// Действие с настройками передаёт [settingTitle]: ошибка назовёт настройки их названиями, а не ключами.
Future<T?> runAction<T>(
  BuildContext context,
  Future<T> Function() f, {
  SettingTitle? settingTitle,
}) async {
  final messenger = ScaffoldMessenger.of(context);
  final l = AppLocalizations.of(context);
  try {
    return await f();
  } on SessionLost {
    return null;
  } on ApiException catch (e) {
    messenger.showSnackBar(
      SnackBar(content: Text(apiErrorText(l, e, settingTitle: settingTitle))),
    );
  } on PlatformCommandError catch (e) {
    messenger.showSnackBar(SnackBar(content: Text(actionErrorText(l, e))));
  }
  return null;
}

/// Открыть кабинет уже вошедшим: одноразовая ссылка (`POST /v1/me/handoff`, 60 с) в Trusted Web Activity — вкладке
/// браузера без строки адреса в задаче приложения, в цветах его темы ([cabinetStyle]). [next] — путь кабинета после
/// входа. Запасные пути (docs/07, «Кабинет: TWA и Custom Tab») — строкой в журнале «cabinet opened as a Custom Tab: …»:
/// ссылка не на origin кабинета (`cabinet_url`), браузер не умеет TWA, связь сайта с приложением не подтверждена
/// (assetlinks.json, другая подпись — отладочная сборка); браузера с Custom Tabs нет — url_launcher, как раньше.
Future<void> openCabinet(
  BuildContext context,
  AppServices s, {
  String? next,
}) async {
  final style = cabinetStyle(Theme.of(context));
  await runAction(context, () async {
    final h = await s.account.guard(
      'POST /v1/me/handoff',
      () => s.api.handoff(next: next),
    );
    s.log.info(
      'cabinet opened by a one-time link${next == null ? '' : ' to ${Uri.parse(next).path}'}',
    );
    final cabinet = s.account.cabinet;
    if (!sameOrigin(h.url, cabinet)) {
      // TWA — только для origin, связь которого с приложением подтверждает assetlinks.json кабинета; адрес — без
      // фрагмента (там одноразовый код).
      s.log.warn(
        'cabinet opened as a Custom Tab: the one-time link is on ${h.url.scheme}://${h.url.authority}, not on the cabinet origin ${cabinet.scheme}://${cabinet.authority}',
      );
      await s.platform.openInBrowser(h.url);
      return;
    }
    final r = await s.platform.openCabinetTab(h.url, style);
    switch (r.mode) {
      case 'twa':
        s.log.info(
          'cabinet opened as a Trusted Web Activity in ${r.browser}${r.reason == null ? '' : ' (${r.reason})'}',
        );
      case 'custom_tab':
        s.log.warn(
          'cabinet opened as a Custom Tab in ${r.browser}: ${r.reason}',
        );
      case 'browser':
        // Windows: Trusted Web Activity нет — кабинет в браузере по умолчанию (docs/08, «Интерфейс на Windows»).
        s.log.info('cabinet opened in the default browser (${r.reason})');
      case 'none':
        s.log.warn(
          'cabinet opened as a Custom Tab: ${r.reason}; opening it by url_launcher (Custom Tab or the browser)',
        );
        await s.platform.openInBrowser(h.url);
      default:
        // Мост и интерфейс — из одной сборки: другого ответа не бывает; если бывает — в журнал и ошибкой на экран.
        s.log.error('cabinet: unknown open mode "${r.mode}" from the bridge');
        throw PlatformCommandError(
          'browser_unavailable',
          'unknown cabinet open mode ${r.mode}',
        );
    }
  });
}

/// Одинаковые схема, хост и порт (origin) у [a] и [b].
bool sameOrigin(Uri a, Uri b) =>
    a.scheme.toLowerCase() == b.scheme.toLowerCase() &&
    a.host.toLowerCase() == b.host.toLowerCase() &&
    a.port == b.port;

/// Цвета вкладки кабинета — тема приложения сейчас: строка состояния и панель навигации цвета фона экранов
/// (`colorScheme.surface`), тёмная тема — тёмная схема браузера. Так вкладка выглядит частью приложения.
CabinetStyle cabinetStyle(ThemeData theme) => CabinetStyle(
  dark: theme.brightness == Brightness.dark,
  toolbarColor: theme.colorScheme.surface.toARGB32(),
  navigationBarColor: theme.colorScheme.surface.toARGB32(),
);

/// Отступы прокручиваемого экрана: [base] и снизу — системная панель навигации ([MediaQuery.paddingOf]). Приложение
/// рисует под системными панелями (edge-to-edge, обязательно с Android 15): без этого отступа последняя строка экрана
/// уходила под панель навигации (полевой отчёт 0.1.4). Сверху отступ даёт AppBar, по бокам — Scaffold, а клавиатуру
/// MediaQuery уже вычитает (с открытой клавиатурой нижний отступ — 0). Каждый прокручиваемый экран берёт отступы
/// отсюда — проверяет test/screen_padding_test.dart.
EdgeInsets screenPadding(
  BuildContext context, [
  EdgeInsets base = EdgeInsets.zero,
]) => base.copyWith(bottom: base.bottom + MediaQuery.paddingOf(context).bottom);

/// Текст ошибки красным.
class ErrorText extends StatelessWidget {
  const ErrorText(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 8),
    child: Text(
      text,
      key: const Key('error-text'),
      style: TextStyle(color: Theme.of(context).colorScheme.error),
    ),
  );
}

/// Плашка «Обновите приложение» (426 `client_update_required`, `Tayra-Client-Update`, `min_client_versions`): VPN
/// работает и без обновления, меняющие действия — нет. Ссылки на загрузку нет — кнопки нет (текст остаётся).
class UpdateBanner extends StatelessWidget {
  const UpdateBanner({super.key, required this.services});

  final AppServices services;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return ValueListenableBuilder<ClientUpdate?>(
      valueListenable: services.update,
      builder: (context, u, _) {
        if (u == null) return const SizedBox.shrink();
        final url = u.downloadUrl;
        final scheme = Theme.of(context).colorScheme;
        final fg = scheme.onPrimaryContainer;
        return Card(
          key: const Key('update-banner'),
          color: scheme.primaryContainer,
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l.errorsClientUpdateRequired(u.minBuild),
                  style: TextStyle(color: fg),
                ),
                if (url != null)
                  Align(
                    alignment: Alignment.centerRight,
                    child: TextButton(
                      style: TextButton.styleFrom(foregroundColor: fg),
                      onPressed: () => runAction(
                        context,
                        () => services.platform.openExternal(url),
                      ),
                      child: Text(l.actionUpdateApp),
                    ),
                  ),
              ],
            ),
          ),
        );
      },
    );
  }
}

/// Плашка с текстом и кнопкой (подписка закончилась, доступ приостановлен, запрос журнала).
class NoticeCard extends StatelessWidget {
  const NoticeCard({
    super.key,
    required this.text,
    this.action,
    this.onAction,
    this.critical = false,
  });

  final String text;
  final String? action;
  final VoidCallback? onAction;
  final bool critical;

  // Текст и кнопка — цветом «на контейнере» (onErrorContainer, onSecondaryContainer), а не onSurface: иначе контраст
  // зависит от темы (tayra_theme.dart).
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final fg = critical ? scheme.onErrorContainer : scheme.onSecondaryContainer;
    return Card(
      color: critical ? scheme.errorContainer : scheme.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(text, style: TextStyle(color: fg)),
            if (action != null)
              Align(
                alignment: Alignment.centerRight,
                child: TextButton(
                  style: TextButton.styleFrom(foregroundColor: fg),
                  onPressed: onAction,
                  child: Text(action!),
                ),
              ),
          ],
        ),
      ),
    );
  }
}

/// Флаг страны из кода ISO 3166-1 alpha-2 (региональные символы); не код — пусто.
String flagOf(String country) {
  if (!RegExp(r'^[A-Za-z]{2}$').hasMatch(country)) return '';
  final c = country.toUpperCase();
  return String.fromCharCodes([
    0x1F1E6 + c.codeUnitAt(0) - 0x41,
    0x1F1E6 + c.codeUnitAt(1) - 0x41,
  ]);
}

/// Ненавязчивая пометка пути до API (docs/07, «Резервные адреса»): связь через VPN по сохранённой ленте или через
/// резервный адрес. [browserHint] — ещё и что вход через Telegram и оплата открываются на основном адресе (кабинет и
/// App Links — только там). Обычный путь — ничего.
class ApiRouteNote extends StatelessWidget {
  const ApiRouteNote({
    super.key,
    required this.services,
    this.browserHint = false,
  });

  final AppServices services;
  final bool browserHint;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: services.route,
    builder: (context, _) {
      final l = AppLocalizations.of(context);
      final r = services.route;
      final String? text;
      if (r.viaTunnel) {
        // Браузер тоже идёт через VPN: о кабинете на основном адресе говорить незачем.
        text = l.homeApiViaVpn;
      } else if (r.usingReserve) {
        text = browserHint
            ? '${l.commonApiReserve} ${l.commonApiReserveBrowser}'
            : l.commonApiReserve;
      } else {
        text = null;
      }
      if (text == null) return const SizedBox.shrink();
      return Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Text(
          text,
          key: const Key('api-route-note'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      );
    },
  );
}
