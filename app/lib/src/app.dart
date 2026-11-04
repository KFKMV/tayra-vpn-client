import 'dart:async';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../l10n/app_localizations.dart';
import 'account/account_controller.dart';
import 'account/api_route.dart';
import 'account/bootstrap.dart';
import 'account/google_sign_in.dart';
import 'config.dart';
import 'diag/jank_watch.dart';
import 'log.dart';
import 'platform/platform.dart';
import 'platform/windows/windows_shell.dart';
import 'reports/block_report_queue.dart';
import 'screens/home_screen.dart';
import 'screens/setup_screen.dart';
import 'screens/sign_in_screen.dart';
import 'screens/subscription_screen.dart';
import 'session_store.dart';
import 'settings/local_settings.dart';
import 'theme/tayra_theme.dart';
import 'update/update_controller.dart';
import 'vpn/vpn_controller.dart';

/// Всё, что нужно экранам: журнал, параметры сборки, настройки, токен сессии, клиент API, состояние VPN и аккаунта,
/// платформа (браузер, «Поделиться», App Links), плашка обязательного обновления, обновление по подписанному списку
/// версий ([UpdateController]), очередь отчётов о блокировках и путь до API (резервный адрес, VPN по сохранённой ленте
/// — [ApiRoute]).
class AppServices {
  AppServices({
    required this.log,
    required this.config,
    required this.settings,
    required this.tokens,
    required this.api,
    required this.vpn,
    required this.platform,
    required this.account,
    required this.update,
    required this.updates,
    required this.reports,
    required this.route,
    required this.bootstrap,
    this.sessionToken,
  });

  final AppLog log;
  final AppConfig config;
  final LocalSettingsStore settings;
  final TokenStore tokens;
  final TayraApi api;
  final VpnController vpn;
  final PlatformBridge platform;
  final AccountController account;
  final UpdateNotice update;

  /// Обновление приложения по подписанному списку версий (docs/07, «Обновления»).
  final UpdateController updates;
  final BlockReportQueue reports;
  final ApiRoute route;

  /// Ключ ожидающего входа через бота без доступа к панели и разбор упаковки (account/bootstrap.dart).
  final BootstrapKeys bootstrap;

  /// Токен текущей сессии; null — вход не выполнен. Читает TayraApi (Authorization: Bearer).
  String? sessionToken;

  /// Оболочка Windows: трей, автозапуск, уведомления (main.dart ставит её после запуска служб); null — Android или
  /// оболочки нет (тесты без раннера).
  WindowsShell? desktop;

  /// Ответы Telegram, пришедшие ссылкой App Link (/app-return/telegram): их ждёт экран входа.
  final telegramReturns = StreamController<TelegramReturn>.broadcast();

  /// Ожидающая попытка входа или привязки через Google (верификатор PKCE и state — только в памяти процесса).
  final google = GoogleAttempts();

  /// Ответы Google, пришедшие ссылкой App Link (/app-return/google): их ждут экран входа и «Аккаунт».
  final googleReturns = StreamController<GoogleReturn>.broadcast();

  /// Сообщения поверх любого экрана (возврат после оплаты, сессия кончилась).
  final messenger = GlobalKey<ScaffoldMessengerState>();
  final navigator = GlobalKey<NavigatorState>();

  /// Экран сверху для строки зависания интерфейса (diag/jank_watch.dart): наблюдатель главного навигатора.
  final screens = ScreenTracker();

  void showMessage(String text) =>
      messenger.currentState?.showSnackBar(SnackBar(content: Text(text)));

  /// Панель продолжила на прежнем устройстве этого телефона (`reused: true`): сообщение поверх любого экрана.
  void deviceReused() {
    final ctx = messenger.currentContext;
    if (ctx != null && ctx.mounted) {
      showMessage(AppLocalizations.of(ctx).devicesReused);
    } else {
      log.warn('device reused: no screen to show the message on');
    }
  }

  /// Сессия кончилась на панели (401 `session_required`): токен и устройство удаляются, экран входа — сам (корень
  /// слушает [account]), сообщение — поверх.
  Future<void> sessionLost() async {
    log.warn('session ended on the panel: signing in again');
    await tokens.delete();
    sessionToken = null;
    await desktop?.signedOut();
    navigator.currentState?.popUntil((r) => r.isFirst);
    await account.clear();
    final ctx = messenger.currentContext;
    if (ctx != null && ctx.mounted) {
      showMessage(AppLocalizations.of(ctx).errorsSessionRequired);
    }
  }
}

class TayraApp extends StatefulWidget {
  const TayraApp({super.key, required this.services});

  final AppServices services;

  @override
  State<TayraApp> createState() => _TayraAppState();
}

class _TayraAppState extends State<TayraApp> {
  late final StreamSubscription<SettingsChange> _settingsSub;
  late final StreamSubscription<String> _linksSub;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    _settingsSub = s.settings.changes.listen((_) => setState(() {}));
    _linksSub = s.platform.appLinks.listen(_onLink);
    unawaited(_takeLaunchLink());
  }

  @override
  void dispose() {
    unawaited(_settingsSub.cancel());
    unawaited(_linksSub.cancel());
    super.dispose();
  }

  Future<void> _takeLaunchLink() async {
    try {
      final link = await s.platform.takeLaunchLink();
      if (link != null) _onLink(link);
    } on PlatformCommandError catch (e) {
      // Ссылку запуска не прочесть — приложение открывается как обычно; причина — в журнале (platform.dart).
      s.log.warn('launch link skipped: ${e.code}');
    }
  }

  /// Ссылка App Link кабинета. В журнал — только путь: в адресе бывает ответ Telegram.
  void _onLink(String raw) {
    final uri = Uri.tryParse(raw);
    if (uri == null) {
      s.log.warn('app link is not a URL: ignored');
      return;
    }
    final AppReturn? r;
    try {
      r = AppReturn.parse(uri, cabinet: s.account.cabinet);
    } on FormatException catch (e) {
      s.log.warn('app link ${uri.path} is malformed: ${e.message}');
      return;
    }
    switch (r) {
      case null:
        s.log.warn(
          'app link ${uri.host}${uri.path} is not a cabinet return path: ignored',
        );
      case TelegramReturn():
        if (!s.telegramReturns.hasListener) {
          s.log.warn(
            'telegram answer arrived while no sign-in is waiting: ignored',
          );
          return;
        }
        s.log.info('telegram answer received by app link');
        s.telegramReturns.add(r);
      case GoogleReturn():
        if (!s.googleReturns.hasListener) {
          s.log.warn(
            'google answer arrived while no screen is waiting: ignored',
          );
          return;
        }
        s.log.info('google answer received by app link ($r)');
        s.googleReturns.add(r);
      case PaymentReturn(:final paymentId):
        s.log.info(
          'payment return by app link (payment ${paymentId ?? 'unknown'})',
        );
        unawaited(_paymentReturned());
    }
  }

  /// После оплаты: «Проверяем оплату…», подписка заново и экран подписки.
  Future<void> _paymentReturned() async {
    final ctx = s.messenger.currentContext;
    if (ctx != null) {
      s.showMessage(AppLocalizations.of(ctx).subscriptionPaymentReturn);
    }
    if (s.sessionToken == null) return;
    try {
      await s.account.refresh();
    } on ApiException catch (e) {
      s.log.warn('subscription refresh after payment failed: ${e.code}');
    } on SessionLost {
      return;
    }
    final nav = s.navigator.currentState;
    if (nav != null && s.account.device != null) {
      unawaited(
        nav.push(
          MaterialPageRoute<void>(
            builder: (_) => SubscriptionScreen(services: s),
          ),
        ),
      );
    }
  }

  Future<void> _signedIn(Session session) async {
    await s.tokens.write(session.token);
    s.log.info(
      'signed in: user ${session.userId}, session until ${session.expiresAt.toUtc().toIso8601String()}',
    );
    setState(() => s.sessionToken = session.token);
  }

  Future<void> _signOut() async {
    try {
      await s.api.logout();
    } on ApiException catch (e) {
      // Сессию на панели закрыть не удалось — на устройстве она всё равно удаляется; причина — в журнале.
      s.log.warn(
        'logout request failed: ${e.code} ${e.message}; the local session is removed anyway',
      );
    }
    await s.tokens.delete();
    s.sessionToken = null;
    await s.account.clear();
    await s.desktop?.signedOut();
    s.log.info('signed out');
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final lang = s.settings.value('language');
    return MaterialApp(
      onGenerateTitle: (c) => AppLocalizations.of(c).appTitle,
      scaffoldMessengerKey: s.messenger,
      navigatorKey: s.navigator,
      navigatorObservers: [s.screens],
      theme: tayraLightTheme(),
      darkTheme: tayraDarkTheme(),
      themeMode: themeModeOf(s.settings.value('theme_mode')),
      // «Как в системе» — язык ОС; языка нет среди переводов — английский (docs/07-configuration.md).
      locale: lang == 'system' ? null : Locale(lang),
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      // Корень слушает аккаунт: выход, конец сессии и привязка устройства меняют экран сами.
      home: ListenableBuilder(
        listenable: s.account,
        builder: (context, _) {
          if (s.sessionToken == null) {
            return SignInScreen(services: s, onSignedIn: _signedIn);
          }
          if (s.account.device == null) {
            return SetupScreen(services: s, onSignOut: _signOut);
          }
          return HomeScreen(services: s, onSignOut: _signOut);
        },
      ),
    );
  }
}
