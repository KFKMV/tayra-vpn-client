import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/bootstrap.dart';
import '../account/device_store.dart';
import '../account/google_sign_in.dart';
import '../account/loopback_sign_in.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../platform/platform.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import '../widgets/other_owner_card.dart';

enum _Step { email, code, twoFactor, telegram, bot, bootstrap, google }

/// Вход: код из письма, второй шаг 2FA, Telegram через мост кабинета (/login/telegram-app → App Link
/// /app-return/telegram), запасной путь — подтверждение в Telegram-боте (VPN-system docs/05, docs/18), и Google
/// (Custom Tab на адрес Google с PKCE → App Link /app-return/google; account/google_sign_in.dart). Сессия —
/// `"session": "app"` (TayraApi.sessionMode), токен — в Keystore (session_store.dart).
///
/// Без App Link (Windows, [PlatformFeatures.appLinks] нет) Google и Telegram-виджет возвращаются на loopback приложения
/// (account/loopback_sign_in.dart, RFC 8252): Google — тем же обменом кода итога с верификатором, Telegram-виджет —
/// попыткой `/v1/auth/telegram/app/*` с PKCE (docs/08, «Вход на Windows»).
///
/// Ни один адрес API не ответил ([EndpointPool.allFailed]) — ещё и «Войти через Telegram-бота» без панели
/// (account/bootstrap.dart): ссылка на бота с открытым ключом, код от бота — из буфера обмена при возврате в приложение
/// или вручную; код даёт сессию, устройство и стартовую ленту, а дальше — «Подключить и повторить» на главном экране.
class SignInScreen extends StatefulWidget {
  const SignInScreen({
    super.key,
    required this.services,
    required this.onSignedIn,
  });

  final AppServices services;
  final Future<void> Function(Session session) onSignedIn;

  @override
  State<SignInScreen> createState() => _SignInScreenState();
}

class _SignInScreenState extends State<SignInScreen>
    with WidgetsBindingObserver {
  final _email = TextEditingController();
  final _code = TextEditingController();
  final _package = TextEditingController();
  var _step = _Step.email;
  var _busy = false;
  String? _request;
  String? _challenge;
  String? _error;

  /// state моста Telegram, который ждёт ответа; null — не ждём.
  String? _telegramState;
  StreamSubscription<TelegramReturn>? _telegramSub;
  StreamSubscription<GoogleReturn>? _googleSub;
  Timer? _botPoll;

  /// Ожидание браузера на loopback (Windows): отмена входа его закрывает.
  LoopbackListener? _loopback;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    s.route.addListener(_onRoute);
    _telegramSub = s.telegramReturns.stream.listen(_onTelegramReturn);
    _googleSub = s.googleReturns.stream.listen(_onGoogleReturn);
    unawaited(_resumeBootstrap());
    if (s.account.config == null) {
      unawaited(
        s.account.loadConfig().then((_) => mounted ? setState(() {}) : null),
      );
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    s.route.removeListener(_onRoute);
    _email.dispose();
    _code.dispose();
    _package.dispose();
    _botPoll?.cancel();
    _loopback?.cancel();
    unawaited(_telegramSub?.cancel());
    unawaited(_googleSub?.cancel());
    super.dispose();
  }

  void _fail(ApiException e) {
    s.log.warn('sign-in step ${_step.name} failed: ${e.code}');
    if (mounted) {
      setState(() => _error = actionErrorText(AppLocalizations.of(context), e));
    }
  }

  Future<void> _result(SignInResult r) async {
    switch (r) {
      case SignedIn(:final session):
        await widget.onSignedIn(session);
      case TwoFactorRequired(:final challenge):
        _challenge = challenge;
        _code.clear();
        if (mounted) setState(() => _step = _Step.twoFactor);
    }
  }

  Future<void> _submit() async {
    final l = AppLocalizations.of(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      switch (_step) {
        case _Step.email:
          _request = await s.api.emailStart(
            _email.text.trim(),
            lang: l.localeName,
          );
          if (mounted) setState(() => _step = _Step.code);
        case _Step.code:
          await _result(
            await s.api.emailVerify(
              email: _email.text.trim(),
              request: _request!,
              code: _code.text.trim(),
            ),
          );
        case _Step.twoFactor:
          await widget.onSignedIn(
            await s.api.twoFactor(
              challenge: _challenge!,
              code: _code.text.trim(),
            ),
          );
        case _Step.telegram:
        case _Step.bot:
        case _Step.bootstrap:
        case _Step.google:
          break;
      }
    } on ApiException catch (e) {
      _fail(e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Вход через Telegram: мост кабинета в Custom Tab; ответ придёт ссылкой App Link с нашим state.
  Future<void> _telegram() async {
    final state = newAppState();
    setState(() {
      _error = null;
      _telegramState = state;
      _step = _Step.telegram;
    });
    s.log.info('telegram sign-in: opening the cabinet bridge');
    try {
      await s.platform.openInBrowser(
        telegramBridgeUrl(s.account.cabinet, state),
      );
    } on PlatformCommandError catch (e) {
      if (!mounted) return;
      setState(() {
        _telegramState = null;
        _step = _Step.email;
        _error = actionErrorText(AppLocalizations.of(context), e);
      });
    }
  }

  Future<void> _onTelegramReturn(TelegramReturn r) async {
    final l = AppLocalizations.of(context);
    if (_telegramState == null || r.state != _telegramState) {
      // Чужой или старый ответ: данные Telegram не отправляются.
      s.log.warn('telegram answer with an unknown state: refused');
      setState(() {
        _step = _Step.email;
        _error = l.signInTelegramStateMismatch;
      });
      return;
    }
    _telegramState = null;
    setState(() => _busy = true);
    try {
      await _result(await s.api.telegramWidget(r.fields));
    } on ApiException catch (e) {
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Вход через Google: попытка на панели (S256 верификатора и state — google_sign_in.dart) и адрес Google в Custom Tab;
  /// ответ придёт ссылкой App Link /app-return/google.
  Future<void> _google() async {
    if (!s.platform.features.appLinks) return _googleLoopback();
    final a = s.google.start(GooglePurpose.signIn);
    setState(() {
      _error = null;
      _busy = true;
    });
    try {
      final start = await s.api.googleStart(
        challenge: a.challenge,
        state: a.state,
      );
      s.log.info('google sign-in: opening Google in the browser ($start)');
      if (mounted) setState(() => _step = _Step.google);
      await s.platform.openInBrowser(start.url);
    } on ApiException catch (e) {
      s.google.cancel();
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
    } on PlatformCommandError catch (e) {
      s.google.cancel();
      if (mounted) {
        setState(() {
          _step = _Step.email;
          _error = actionErrorText(AppLocalizations.of(context), e);
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Страница браузеру после возврата на loopback — на языке интерфейса.
  LoopbackPages _loopbackPages() {
    final l = AppLocalizations.of(context);
    return LoopbackPages(
      lang: l.localeName,
      done: l.signInLoopbackPageDone,
      failed: l.signInLoopbackPageFailed,
    );
  }

  /// Отказ возврата на loopback: отмена — строка журнала, остальное — текст с кодом.
  void _loopbackFailed(String what, LoopbackError e) {
    _loopback = null;
    if (e.code == LoopbackError.cancelled) {
      s.log.info('$what: waiting for the browser is cancelled');
      return;
    }
    s.log.warn('$what: ${e.code}: ${e.message}');
    if (!mounted) return;
    setState(() {
      _step = _Step.email;
      _error = errorText(
        AppLocalizations.of(context),
        code: e.code,
        message: e.message,
      );
    });
  }

  /// Google без App Link (Windows): адрес возврата — loopback приложения; браузер приносит код итога и state в
  /// параметрах запроса, дальше — тот же обмен, что у App Link ([_onGoogleReturn]).
  Future<void> _googleLoopback() async {
    setState(() {
      _error = null;
      _busy = true;
    });
    final LoopbackListener listener;
    try {
      listener = await LoopbackListener.open(_loopbackPages());
    } on LoopbackError catch (e) {
      if (mounted) setState(() => _busy = false);
      _loopbackFailed('google sign-in', e);
      return;
    }
    _loopback = listener;
    final a = s.google.start(GooglePurpose.signIn);
    try {
      final start = await s.api.googleStart(
        challenge: a.challenge,
        state: a.state,
        redirectUri: listener.redirectUri,
      );
      s.log.info(
        'google sign-in: opening Google in the browser, the answer comes back to the loopback of the app ($start)',
      );
      if (mounted) setState(() => _step = _Step.google);
      await s.platform.openInBrowser(start.url);
    } on ApiException catch (e) {
      listener.cancel();
      _loopback = null;
      s.google.cancel();
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
      return;
    } on PlatformCommandError catch (e) {
      listener.cancel();
      _loopback = null;
      s.google.cancel();
      if (mounted) {
        setState(() {
          _step = _Step.email;
          _error = actionErrorText(AppLocalizations.of(context), e);
        });
      }
      return;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    final Map<String, String> q;
    try {
      q = await listener.next();
    } on LoopbackError catch (e) {
      s.google.cancel();
      _loopbackFailed('google sign-in', e);
      return;
    }
    _loopback = null;
    if (!mounted) return;
    final result = q['google_result'];
    await _onGoogleReturn(
      result != null && result.isNotEmpty
          ? GoogleReturn(result: result, state: q['google_state'])
          : GoogleReturn(
              error: q['google_error'] ?? LoopbackError.requestInvalid,
            ),
    );
  }

  /// Telegram-виджет без App Link (Windows): попытка с PKCE на панели, страница кабинета в браузере, код итога — на
  /// loopback приложения, затем обмен кода с верификатором (`/v1/auth/telegram/app/*`).
  Future<void> _telegramLoopback() async {
    setState(() {
      _error = null;
      _busy = true;
    });
    final LoopbackListener listener;
    try {
      listener = await LoopbackListener.open(_loopbackPages());
    } on LoopbackError catch (e) {
      if (mounted) setState(() => _busy = false);
      _loopbackFailed('telegram sign-in', e);
      return;
    }
    _loopback = listener;
    // Верификатор и state — так же, как у Google (google_sign_in.dart): случайные, только в памяти этого окна.
    final a = GoogleAttempts().start(GooglePurpose.signIn);
    try {
      final start = await s.api.telegramAppStart(
        challenge: a.challenge,
        state: a.state,
        redirectUri: listener.redirectUri,
      );
      s.log.info(
        'telegram sign-in: opening the cabinet bridge in the browser, the answer comes back to the loopback of the app ($start)',
      );
      if (mounted) setState(() => _step = _Step.telegram);
      await s.platform.openInBrowser(start.url);
    } on ApiException catch (e) {
      listener.cancel();
      _loopback = null;
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
      return;
    } on PlatformCommandError catch (e) {
      listener.cancel();
      _loopback = null;
      if (mounted) {
        setState(() {
          _step = _Step.email;
          _error = actionErrorText(AppLocalizations.of(context), e);
        });
      }
      return;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    final Map<String, String> q;
    try {
      q = await listener.next();
    } on LoopbackError catch (e) {
      _loopbackFailed('telegram sign-in', e);
      return;
    }
    _loopback = null;
    if (!mounted) return;
    final l = AppLocalizations.of(context);
    final code = q['code'];
    if (code == null || code.isEmpty || q['state'] != a.state) {
      s.log.warn(
        'telegram answer on the loopback without a code or with a foreign state: refused',
      );
      setState(() {
        _step = _Step.email;
        _error = l.signInTelegramStateMismatch;
      });
      return;
    }
    setState(() => _busy = true);
    try {
      await _result(
        await s.api.telegramAppFinish(code: code, verifier: a.verifier),
      );
    } on ApiException catch (e) {
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _onGoogleReturn(GoogleReturn r) async {
    final l = AppLocalizations.of(context);
    if (!s.google.waiting(GooglePurpose.signIn) && _step != _Step.google) {
      // Ответ привязки (его ждёт «Аккаунт») или вход здесь не начат.
      if (!s.google.waiting(GooglePurpose.link)) {
        s.log.warn('google answer without a sign-in started here: refused');
        setState(() => _error = l.signInGoogleStateMismatch);
      }
      return;
    }
    if (r.error case final code?) {
      s.google.cancel();
      s.log.warn('google sign-in: the panel did not find the attempt: $code');
      setState(() {
        _step = _Step.email;
        _error = errorText(l, code: code, message: code);
      });
      return;
    }
    final take = s.google.take(r, GooglePurpose.signIn);
    if (take case GoogleRefused(:final reason)) {
      s.log.warn('google answer refused: ${reason.name}');
      setState(() {
        _step = _Step.email;
        _error = l.signInGoogleStateMismatch;
      });
      return;
    }
    final ok = take as GoogleAccepted;
    setState(() => _busy = true);
    try {
      await _result(
        await s.api.googleFinish(result: ok.result, verifier: ok.verifier),
      );
    } on ApiException catch (e) {
      // Аккаунт с почтой Google уже есть: вход по коду на эту почту, затем «Привязать Google» в «Аккаунте».
      if (e.code == 'google_link_required' && e.params['email'] is String) {
        _email.text = e.params['email']! as String;
      }
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Запасной путь: подтверждение в боте (oauth.telegram.org недоступен). Опрос — раз в 2 секунды, до срока запроса.
  Future<void> _bot() async {
    setState(() {
      _error = null;
      _busy = true;
    });
    try {
      final login = await s.api.botLoginStart();
      s.log.info('telegram bot sign-in started');
      if (!mounted) return;
      setState(() => _step = _Step.bot);
      await s.platform.openExternal(login.url);
      _botPoll = Timer.periodic(
        const Duration(seconds: 2),
        (t) => _pollBot(t, login),
      );
    } on ApiException catch (e) {
      _fail(e);
      if (mounted) setState(() => _step = _Step.email);
    } on PlatformCommandError catch (e) {
      if (mounted) {
        setState(() {
          _step = _Step.email;
          _error = actionErrorText(AppLocalizations.of(context), e);
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  var _polling = false;

  Future<void> _pollBot(Timer t, BotLogin login) async {
    if (_polling) return;
    if (DateTime.now().isAfter(login.expiresAt)) {
      t.cancel();
      s.log.warn('telegram bot sign-in expired without an answer');
      if (mounted) {
        setState(() {
          _step = _Step.email;
          _error = AppLocalizations.of(context).signInBotExpired;
        });
      }
      return;
    }
    _polling = true;
    try {
      final r = await s.api.botLoginPoll(login.request);
      if (r case BotLoginDone(:final result)) {
        t.cancel();
        await _result(result);
      }
    } on ApiException catch (e) {
      // Нет сети — следующий опрос; ответ «Нет» или запрос погашен — конец.
      if (e.code != ApiException.network) {
        t.cancel();
        _fail(e);
        if (mounted) setState(() => _step = _Step.email);
      }
    } finally {
      _polling = false;
    }
  }

  /// Путь до API изменился (адреса не отвечают или снова отвечают): кнопка входа через бота без панели.
  void _onRoute() {
    if (mounted) setState(() {});
  }

  /// Вход через бота уже начат (приложение перезапустили, пока человек был в Telegram) — ждём код дальше.
  Future<void> _resumeBootstrap() async {
    try {
      await s.bootstrap.pending();
    } on BootstrapError {
      return; // входа нет или он устарел (ключ удалён): обычный экран входа
    }
    s.log.info(
      'bot sign-in without the panel is pending: waiting for the code',
    );
    if (mounted && _step == _Step.email) {
      setState(() => _step = _Step.bootstrap);
    }
  }

  /// «Войти через Telegram-бота» без панели: новый ключ и бот в Telegram.
  Future<void> _startBootstrap() async {
    setState(() {
      _error = null;
      _busy = true;
    });
    try {
      final link = await s.bootstrap.start(s.config.botUsername);
      s.log.info(
        'bot sign-in without the panel started: opening @${s.config.botUsername}',
      );
      if (mounted) setState(() => _step = _Step.bootstrap);
      await s.platform.openExternal(link);
    } on PlatformCommandError catch (e) {
      if (mounted) {
        setState(
          () => _error = actionErrorText(AppLocalizations.of(context), e),
        );
      }
    } on Exception catch (e) {
      s.log.error('bot sign-in key is not saved', e);
      if (mounted) _bootstrapFailed(BootstrapError.storeFailed, '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// «Открыть бота ещё раз» — с тем же ключом: код из уже присланного сообщения подходит.
  Future<void> _reopenBot() async {
    try {
      await s.platform.openExternal(
        await s.bootstrap.linkFor(s.config.botUsername),
      );
    } on BootstrapError catch (e) {
      _bootstrapFailed(e.code, e.message);
    } on PlatformCommandError catch (e) {
      if (mounted) {
        setState(
          () => _error = actionErrorText(AppLocalizations.of(context), e),
        );
      }
    }
  }

  /// Возврат в приложение, пока ждём код: код из буфера обмена — сам (человек только что скопировал его в Telegram).
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed &&
        _step == _Step.bootstrap &&
        !_busy) {
      unawaited(_fromClipboard(auto: true));
    }
  }

  /// Код из буфера обмена. [auto] — при возврате в приложение: кода нет — строка в журнале, без ошибки на экране.
  Future<void> _fromClipboard({bool auto = false}) async {
    final String text;
    try {
      text = (await Clipboard.getData(Clipboard.kTextPlain))?.text ?? '';
    } on Exception catch (e) {
      // Буфер обмена не прочитался (система отказала): код можно вставить в поле вручную.
      s.log.warn('bot sign-in: the clipboard is not readable: $e');
      if (!auto) {
        _bootstrapFailed(
          BootstrapError.clipboardEmpty,
          'the clipboard is not readable',
        );
      }
      return;
    }
    if (BootstrapKeys.find(text) == null) {
      s.log.info(
        'bot sign-in: no code in the clipboard${auto ? ' on return' : ''}',
      );
      if (!auto) {
        _bootstrapFailed(
          BootstrapError.clipboardEmpty,
          'no code in the clipboard',
        );
      }
      return;
    }
    s.log.info(
      'bot sign-in: code taken from the clipboard${auto ? ' on return' : ''}',
    );
    _package.text = text.trim();
    await _acceptBootstrap(text);
  }

  void _bootstrapFailed(String code, String message) {
    s.log.warn('bot sign-in package refused: $code ($message)');
    if (mounted) {
      setState(
        () => _error = errorText(
          AppLocalizations.of(context),
          code: code,
          message: message,
        ),
      );
    }
  }

  /// Код от бота: расшифровка своим ключом, устройство и лента — службе, затем вход сессией из кода. Ключ гасится:
  /// второй раз тот же код не применить.
  Future<void> _acceptBootstrap(String text) async {
    if (_busy) return;
    final l = AppLocalizations.of(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    var adopted = false;
    try {
      final key = await s.bootstrap.pending();
      final p = await s.bootstrap.open(text, key);
      await s.account.adoptBootstrap(
        record: AppDeviceRecord(
          id: p.deviceId,
          name: p.deviceName,
          configUrl: p.configUrl,
        ),
        feedBody: p.feed,
        apiEndpoints: p.apiEndpoints,
        subEndpoints: p.subEndpoints,
        feedSignature: p.feedSignature,
        expiresAt: p.expiresAt,
      );
      adopted = true;
      await s.bootstrap.finish();
      s.log.info(
        'signed in by the bot package: device ${p.deviceId}, start feed ${p.feedNodes} of ${p.feedNodesTotal} places'
        '${p.partialFeed ? ' (the full feed comes through the tunnel)' : ''}',
      );
      s.showMessage(l.signInBootstrapDone);
      await widget.onSignedIn(
        Session(
          token: p.sessionToken,
          userId: p.userId,
          expiresAt: p.sessionFirstUseBy,
        ),
      );
    } on BootstrapError catch (e) {
      _bootstrapFailed(e.code, e.message);
    } on VpnCommandError catch (e) {
      s.log.warn(
        'bot sign-in: the vpn service did not take the start feed: ${e.code}',
      );
      if (mounted) setState(() => _error = vpnErrorText(l, e.code));
    } on Exception catch (e) {
      // Хранилище Keystore не записало устройство или токен: вход не состоялся — устройство с телефона убирается, ключ
      // остаётся (тот же код можно вставить ещё раз).
      s.log.error('bot sign-in is not saved on the phone', e);
      if (adopted) await s.account.clear();
      _bootstrapFailed(BootstrapError.storeFailed, '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _back() {
    if (_step == _Step.bootstrap) {
      // Отмена входа через бота: ключ удаляется — присланный код больше не подойдёт.
      unawaited(s.bootstrap.finish());
      s.log.info('bot sign-in without the panel cancelled');
      _package.clear();
    }
    _botPoll?.cancel();
    _loopback?.cancel();
    if (_step == _Step.google) {
      s.google.cancel();
      s.log.info('google sign-in cancelled');
    }
    setState(() {
      _step = _Step.email;
      _telegramState = null;
      _code.clear();
      _error = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final telegram = s.account.config?.telegram;
    // other_origin — запрос к API пришёл не на адрес кабинета (резервный адрес): мост приложения всё равно открывается
    // на кабинете, поэтому вход через Telegram для приложения доступен (VPN-system docs/18, SignInReason).
    final telegramOn =
        telegram != null &&
        (telegram.available || telegram.reason == 'other_origin');
    final google = s.account.config?.google;
    final googleOn =
        google != null && (google.available || google.reason == 'other_origin');
    // Ответы Telegram-виджета и Google приходят ссылкой App Link кабинета, а без неё (Windows, docs/08, «Вход на
    // Windows») — на loopback приложения; вход через Telegram-бота (опрос) — запасной путь на обеих платформах.
    final appLinks = s.platform.features.appLinks;
    return Scaffold(
      appBar: AppBar(title: Text(l.signInTitle)),
      body: ListView(
        padding: screenPadding(context, const EdgeInsets.all(24)),
        children: [
          UpdateBanner(services: s),
          // Резервный адрес: мост Telegram и App Links — только на основном (кабинет), об этом — пометка.
          ApiRouteNote(services: s, browserHint: telegramOn),
          // Windows: VPN этого компьютера — у другого пользователя Windows; когда его kill switch держит без туннеля,
          // интернета для входа нет — «Отключить» здесь же (other_owner_card.dart).
          OtherOwnerCard(services: s),
          ...switch (_step) {
            _Step.email => [
              TextField(
                key: const Key('email'),
                controller: _email,
                keyboardType: TextInputType.emailAddress,
                autofillHints: const [AutofillHints.email],
                // Enter (Windows) и «Готово» на клавиатуре телефона — то же, что «Получить код».
                textInputAction: TextInputAction.go,
                onSubmitted: (_) {
                  if (!_busy) unawaited(_submit());
                },
                decoration: InputDecoration(labelText: l.signInEmailLabel),
              ),
            ],
            _Step.code || _Step.twoFactor => [
              Text(l.signInCodeSent(_email.text.trim())),
              const SizedBox(height: 12),
              TextField(
                key: const Key('code'),
                controller: _code,
                keyboardType: _step == _Step.code
                    ? TextInputType.number
                    : TextInputType.text,
                autofillHints: const [AutofillHints.oneTimeCode],
                // Поле кода — сразу в фокусе; Enter — то же, что «Войти».
                autofocus: true,
                textInputAction: TextInputAction.go,
                onSubmitted: (_) {
                  if (!_busy) unawaited(_submit());
                },
                decoration: InputDecoration(
                  labelText: _step == _Step.code
                      ? l.signInCodeLabel
                      : l.signInTwoFactorLabel,
                ),
              ),
            ],
            _Step.telegram => [
              Text(l.signInTelegramWaiting, key: const Key('telegram-waiting')),
            ],
            _Step.bot => [
              Text(l.signInBotWaiting, key: const Key('bot-waiting')),
            ],
            _Step.google => [
              Text(l.signInGoogleWaiting, key: const Key('google-waiting')),
            ],
            _Step.bootstrap => [
              Text(
                l.signInBootstrapWaiting,
                key: const Key('bootstrap-waiting'),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('bootstrap-code'),
                controller: _package,
                minLines: 1,
                maxLines: 3,
                autocorrect: false,
                enableSuggestions: false,
                decoration: InputDecoration(
                  labelText: l.signInBootstrapCodeLabel,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                children: [
                  OutlinedButton(
                    key: const Key('bootstrap-paste'),
                    onPressed: _busy ? null : () => _fromClipboard(),
                    child: Text(l.signInBootstrapPaste),
                  ),
                  FilledButton(
                    key: const Key('bootstrap-submit'),
                    onPressed: _busy
                        ? null
                        : () => _acceptBootstrap(_package.text),
                    child: Text(l.signInBootstrapSubmit),
                  ),
                ],
              ),
              TextButton(
                key: const Key('bootstrap-reopen'),
                onPressed: _busy ? null : _reopenBot,
                child: Text(l.signInBootstrapReopen),
              ),
            ],
          },
          const SizedBox(height: 16),
          if (_error != null) ErrorText(_error!),
          if (_step == _Step.email ||
              _step == _Step.code ||
              _step == _Step.twoFactor)
            FilledButton(
              key: const Key('submit'),
              onPressed: _busy ? null : _submit,
              child: Text(
                _step == _Step.email ? l.signInSendCode : l.signInVerify,
              ),
            ),
          if (_step != _Step.email)
            TextButton(
              onPressed: _busy ? null : _back,
              child: Text(
                _step == _Step.telegram ||
                        _step == _Step.bot ||
                        _step == _Step.bootstrap ||
                        _step == _Step.google
                    ? l.actionCancel
                    : l.signInChangeEmail,
              ),
            ),
          // Ни один адрес API не ответил: вход через бота без панели — бот ходит к серверу сам (VPN-system docs/05).
          if (_step == _Step.email && s.api.endpoints.allFailed) ...[
            const SizedBox(height: 24),
            Text(l.signInBootstrapHint, key: const Key('bootstrap-hint')),
            const SizedBox(height: 8),
            FilledButton.tonal(
              key: const Key('bot-bootstrap'),
              onPressed: _busy ? null : _startBootstrap,
              child: Text(l.signInWithBotBootstrap),
            ),
          ],
          // «или» — только когда есть что показать после него: настройки панели загружены (telegram != null). Пока
          // GET /v1/config не ответил, второго способа входа не видно, и разделитель не нужен.
          if (_step == _Step.email && telegram != null) ...[
            const SizedBox(height: 24),
            Center(child: Text(l.signInOr)),
            const SizedBox(height: 8),
            // Google: other_origin — запрос к API не на адрес кабинета; приложение само открывает браузер и получает
            // ответ App Link кабинета, поэтому вход доступен (как у Telegram). Выключен на панели — кнопки нет.
            if (googleOn) ...[
              OutlinedButton(
                key: const Key('google'),
                onPressed: _busy ? null : _google,
                child: Text(l.signInWithGoogle),
              ),
              const SizedBox(height: 4),
              Text(
                l.signInGoogleHint,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
            ] else if (google != null && google.reason != 'not_configured')
              Text(
                l.signInGoogleUnavailable,
                key: const Key('google-unavailable'),
              ),
            if (telegramOn) ...[
              OutlinedButton(
                key: const Key('telegram'),
                onPressed: _busy
                    ? null
                    : appLinks
                    ? _telegram
                    : _telegramLoopback,
                child: Text(l.signInWithTelegram),
              ),
              const SizedBox(height: 4),
              Text(
                l.signInTelegramHint,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              TextButton(
                key: const Key('telegram-bot'),
                onPressed: _busy ? null : _bot,
                child: Text(l.signInWithTelegramBot),
              ),
            ] else
              Text(
                l.signInTelegramUnavailable,
                key: const Key('telegram-unavailable'),
              ),
          ],
        ],
      ),
    );
  }
}
