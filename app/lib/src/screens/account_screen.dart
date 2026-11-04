import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:share_plus/share_plus.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../account/google_sign_in.dart';
import '../account/loopback_sign_in.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../widgets/common.dart';

/// Аккаунт: почта, Telegram (привязка через бота) и Google (привязка через браузер с PKCE, ответ — App Link
/// /app-return/google, на Windows — loopback приложения; отвязка), настройки аккаунта по `GET /v1/me/settings` (описания и действующие
/// значения от панели), где выполнен вход, приглашения и удаление аккаунта.
class AccountScreen extends StatefulWidget {
  const AccountScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<AccountScreen> createState() => _AccountScreenState();
}

class _AccountScreenState extends State<AccountScreen> {
  AccountSettings? _settings;
  String? _error;
  var _busy = false;
  StreamSubscription<GoogleReturn>? _googleSub;

  /// Ожидание браузера на loopback (Windows, «Привязать Google»): уход с экрана его закрывает.
  LoopbackListener? _loopback;

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    _googleSub = s.googleReturns.stream.listen(_onGoogleReturn);
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  @override
  void dispose() {
    _loopback?.cancel();
    unawaited(_googleSub?.cancel());
    super.dispose();
  }

  Future<void> _load() async {
    final l = AppLocalizations.of(context);
    try {
      a.me = await a.guard('GET /v1/me', s.api.me);
      final st = await a.guard(
        'GET /v1/me/settings',
        () => s.api.accountSettings(lang: l.localeName),
      );
      if (mounted) {
        setState(() {
          _settings = st;
          _error = null;
        });
      }
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
  }

  Future<void> _set(String key, bool value) async {
    final l = AppLocalizations.of(context);
    setState(() => _busy = true);
    final ch = await runAction(
      context,
      () => a.guard(
        'PATCH /v1/me/settings',
        () => s.api.updateAccountSettings({key: value}),
      ),
      // Ошибка настроек называет их заголовками из GET /v1/me/settings, а не ключами.
      settingTitle: (k) =>
          _settings?.specs.where((x) => x.key == k).firstOrNull?.title,
    );
    if (!mounted) return;
    setState(() => _busy = false);
    if (ch == null) return;
    s.log.info('account setting changed: $key=$value');
    final st = _settings!;
    setState(
      () => _settings = AccountSettings(
        lang: st.lang,
        specs: st.specs,
        values: ch.values,
        effective: ch.effective,
        reasonTitles: st.reasonTitles,
      ),
    );
    if (ch.switchedOff.isNotEmpty) {
      final titles = [
        for (final k in ch.switchedOff)
          st.specs.where((x) => x.key == k).firstOrNull?.title ?? k,
      ];
      s.showMessage(l.settingsAlsoSwitchedOff(titles.join(', ')));
    }
  }

  Future<void> _linkTelegram() async {
    final l = AppLocalizations.of(context);
    await runAction(context, () async {
      final link = await a.guard(
        'POST /v1/me/telegram/link',
        s.api.telegramLink,
      );
      await s.platform.openExternal(link.url);
      s.showMessage(l.accountLinkTelegramHint);
    });
  }

  /// «Привязать Google»: попытка привязки на панели и адрес Google в Custom Tab; ответ — App Link /app-return/google.
  /// Без App Link (Windows) — возврат на loopback приложения ([_linkGoogleLoopback]).
  Future<void> _linkGoogle() async {
    if (!s.platform.features.appLinks) return _linkGoogleLoopback();
    final l = AppLocalizations.of(context);
    final g = s.google.start(GooglePurpose.link);
    final ok = await runAction(context, () async {
      final start = await a.guard(
        'POST /v1/me/google/link',
        () => s.api.googleLinkStart(challenge: g.challenge, state: g.state),
      );
      s.log.info('google link: opening Google in the browser ($start)');
      await s.platform.openInBrowser(start.url);
      return true;
    });
    if (ok == true) {
      s.showMessage(l.accountGoogleWaiting);
    } else {
      s.google.cancel();
    }
  }

  /// «Привязать Google» на компьютере (решение 02.11.2026; docs/08, «Вход на Windows»): тот же путь, что вход через
  /// Google на Windows (sign_in_screen.dart, `_googleLoopback`) — слушатель на `127.0.0.1` (один запрос, 10 мин), попытка
  /// привязки с `redirect_uri` loopback, браузер приносит код итога и state, дальше — тот же обмен, что у App Link
  /// ([_onGoogleReturn]). Отмена (уход с экрана) — строка журнала; остальные отказы — текст с кодом.
  Future<void> _linkGoogleLoopback() async {
    final l = AppLocalizations.of(context);
    final LoopbackListener listener;
    try {
      listener = await LoopbackListener.open(
        LoopbackPages(
          lang: l.localeName,
          done: l.signInLoopbackPageDone,
          failed: l.signInLoopbackPageFailed,
        ),
      );
    } on LoopbackError catch (e) {
      _loopbackFailed(e);
      return;
    }
    if (!mounted) {
      listener.cancel();
      return;
    }
    _loopback = listener;
    final g = s.google.start(GooglePurpose.link);
    final ok = await runAction(context, () async {
      final start = await a.guard(
        'POST /v1/me/google/link',
        () => s.api.googleLinkStart(
          challenge: g.challenge,
          state: g.state,
          redirectUri: listener.redirectUri,
        ),
      );
      s.log.info(
        'google link: opening Google in the browser, the answer comes back to the loopback of the app ($start)',
      );
      await s.platform.openInBrowser(start.url);
      return true;
    });
    if (ok != true) {
      listener.cancel();
      _loopback = null;
      s.google.cancel();
      return;
    }
    s.showMessage(l.accountGoogleWaiting);
    final Map<String, String> q;
    try {
      q = await listener.next();
    } on LoopbackError catch (e) {
      s.google.cancel();
      _loopbackFailed(e);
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

  /// Отказ возврата на loopback: отмена — строка журнала, остальное — текст с кодом.
  void _loopbackFailed(LoopbackError e) {
    _loopback = null;
    if (e.code == LoopbackError.cancelled) {
      s.log.info('google link: waiting for the browser is cancelled');
      return;
    }
    s.log.warn('google link: ${e.code}: ${e.message}');
    if (!mounted) return;
    s.showMessage(
      errorText(AppLocalizations.of(context), code: e.code, message: e.message),
    );
  }

  Future<void> _onGoogleReturn(GoogleReturn r) async {
    // Ответ входа — его ждёт экран входа.
    if (!s.google.waiting(GooglePurpose.link)) return;
    final l = AppLocalizations.of(context);
    if (r.error case final code?) {
      s.google.cancel();
      s.log.warn('google link: the panel did not find the attempt: $code');
      s.showMessage(errorText(l, code: code, message: code));
      return;
    }
    final take = s.google.take(r, GooglePurpose.link);
    if (take case GoogleRefused(:final reason)) {
      s.log.warn('google link answer refused: ${reason.name}');
      s.showMessage(l.signInGoogleStateMismatch);
      return;
    }
    final ok = take as GoogleAccepted;
    final res = await runAction(
      context,
      () => a.guard(
        'POST /v1/me/google',
        () => s.api.googleLink(result: ok.result, verifier: ok.verifier),
      ),
    );
    if (res == null) return;
    s.log.info('google linked: ${res.outcome}');
    s.showMessage(
      res.alreadyLinked ? l.accountGoogleAlreadyLinked : l.accountGoogleLinked,
    );
    await _load();
  }

  Future<void> _unlinkGoogle() async {
    final l = AppLocalizations.of(context);
    final done = await runAction(context, () async {
      await a.guard('DELETE /v1/me/google', s.api.googleUnlink);
      return true;
    });
    if (done != true) return;
    s.log.info('google unlinked');
    s.showMessage(l.accountGoogleUnlinked);
    await _load();
  }

  void _push(Widget Function() page) =>
      Navigator.of(context)
          .push(MaterialPageRoute<void>(builder: (_) => page()));

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final me = a.me;
    final st = _settings;
    final google = a.config?.google;
    final googleOn =
        google != null && (google.available || google.reason == 'other_origin');
    return Scaffold(
      appBar: AppBar(title: Text(l.accountTitle)),
      body: RefreshIndicator(
        onRefresh: _load,
        child: ListView(
          padding: screenPadding(context),
          children: [
            UpdateBanner(services: s),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.all(16),
                child: ErrorText(_error!),
              ),
            if (me != null) ...[
              ListTile(
                leading: const Icon(Icons.mail_outline),
                title: Text(l.accountEmail),
                subtitle: Text(me.email ?? l.accountNotLinked),
              ),
              ListTile(
                key: const Key('telegram-row'),
                leading: const Icon(Icons.send_outlined),
                title: Text(l.accountTelegram),
                subtitle: Text(
                  me.telegramLinked
                      ? (me.telegramUsername == null
                            ? '${me.telegramId}'
                            : '@${me.telegramUsername}')
                      : l.accountNotLinked,
                ),
                trailing: me.telegramLinked
                    ? null
                    : TextButton(
                        key: const Key('link-telegram'),
                        onPressed: _linkTelegram,
                        child: Text(l.actionLinkTelegram),
                      ),
              ),
              // Google: строка есть, когда Google привязан или вход через Google включён на панели (other_origin —
              // приложение входит и так: ответ приходит App Link кабинета).
              if (me.googleLinked || googleOn)
                ListTile(
                  key: const Key('google-row'),
                  leading: const Icon(Icons.account_circle_outlined),
                  title: Text(l.accountGoogle),
                  subtitle: Text(
                    me.googleLinked
                        ? (me.googleEmail ?? l.accountGoogleNoEmail)
                        : l.accountNotLinked,
                  ),
                  trailing: me.googleLinked
                      ? TextButton(
                          key: const Key('unlink-google'),
                          onPressed: _unlinkGoogle,
                          child: Text(l.actionUnlinkGoogle),
                        )
                      // Ответ привязки — App Link (Android) или loopback приложения (Windows, docs/08, «Вход на Windows»).
                      : TextButton(
                          key: const Key('link-google'),
                          onPressed: _linkGoogle,
                          child: Text(l.actionLinkGoogle),
                        ),
                ),
            ],
            if (st != null) ...[
              const Divider(),
              ListTile(
                title: Text(
                  l.accountSettingsTitle,
                  style: Theme.of(context).textTheme.titleMedium,
                ),
              ),
              for (final spec in st.specs)
                if (spec.kind == SettingSpec.kindBool &&
                    st.values[spec.key] is bool)
                  SwitchListTile(
                    key: Key('account-${spec.key}'),
                    title: Text(spec.title),
                    subtitle: Text(
                      [
                        spec.description,
                        // «Включено, но Telegram не привязан» — причина от панели на языке ответа.
                        if (st.effective[spec.key]
                            case SettingEffective(active: false, :final reason?)
                            when st.values[spec.key] == true)
                          st.reasonTitles[reason] ?? reason,
                      ].join('\n'),
                    ),
                    value: st.values[spec.key]! as bool,
                    onChanged: _busy ? null : (v) => _set(spec.key, v),
                  )
                else
                  ListTile(
                    title: Text(spec.title),
                    subtitle: Text(
                      '${spec.description}\n${l.deviceSettingsInCabinet}',
                    ),
                  ),
            ],
            const Divider(),
            ListTile(
              key: const Key('open-sessions'),
              leading: const Icon(Icons.devices_other),
              title: Text(l.accountSessions),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => SessionsScreen(services: s)),
            ),
            ListTile(
              key: const Key('open-invite'),
              leading: const Icon(Icons.card_giftcard),
              title: Text(l.accountInvite),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => InviteScreen(services: s)),
            ),
            ListTile(
              key: const Key('open-delete'),
              leading: Icon(
                Icons.delete_forever_outlined,
                color: Theme.of(context).colorScheme.error,
              ),
              title: Text(l.accountDelete),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => _push(() => DeleteAccountScreen(services: s)),
            ),
          ],
        ),
      ),
    );
  }
}

/// Где выполнен вход (`GET /v1/me/sessions`): клиент, страна, последняя активность; завершить другой вход или все
/// остальные. Адресов нет (их нет и в ответе).
class SessionsScreen extends StatefulWidget {
  const SessionsScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<SessionsScreen> createState() => _SessionsScreenState();
}

class _SessionsScreenState extends State<SessionsScreen> {
  List<SessionInfo>? _sessions;
  String? _error;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  Future<void> _load() async {
    final l = AppLocalizations.of(context);
    try {
      final list = await s.account.guard('GET /v1/me/sessions', s.api.sessions);
      if (mounted) {
        setState(() {
          _sessions = list;
          _error = null;
        });
      }
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
  }

  String _client(AppLocalizations l, ClientInfo c) {
    if (c.app) return l.sessionsApp(c.version ?? '');
    if (c.browser != null && c.os != null) {
      return l.sessionsBrowser(c.browser!, c.os!);
    }
    return c.browser ?? c.os ?? l.sessionsUnknownClient;
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final list = _sessions;
    return Scaffold(
      appBar: AppBar(title: Text(l.accountSessions)),
      body: RefreshIndicator(
        onRefresh: _load,
        child: ListView(
          padding: screenPadding(context),
          children: [
            if (_error != null)
              Padding(
                padding: const EdgeInsets.all(16),
                child: ErrorText(_error!),
              ),
            if (list == null && _error == null)
              const Center(child: CircularProgressIndicator()),
            for (final x in list ?? const <SessionInfo>[])
              ListTile(
                key: Key('session-${x.id}'),
                leading: Icon(
                  x.kind == 'app' ? Icons.smartphone : Icons.language,
                ),
                title: Text(_client(l, x.client)),
                subtitle: Text(
                  [
                    if (x.current) l.sessionsCurrent,
                    if (x.country != null)
                      '${flagOf(x.country!)} ${x.country}'.trim(),
                    l.commonLastActive(formatDateTime(context, x.lastUsedAt)),
                  ].join(' · '),
                ),
                trailing: x.current
                    ? null
                    : TextButton(
                        onPressed: () async {
                          final done = await runAction(context, () async {
                            await s.account.guard(
                              'DELETE /v1/me/sessions/${x.id}',
                              () => s.api.closeSession(x.id),
                            );
                            return true;
                          });
                          if (done == true) await _load();
                        },
                        child: Text(l.sessionsClose),
                      ),
              ),
            if (list != null && list.length > 1)
              Padding(
                padding: const EdgeInsets.all(16),
                child: OutlinedButton(
                  key: const Key('close-others'),
                  onPressed: () async {
                    final n = await runAction(
                      context,
                      () => s.account.guard(
                        'POST /v1/me/sessions/close-others',
                        s.api.closeOtherSessions,
                      ),
                    );
                    if (n == null || !context.mounted) return;
                    s.showMessage(l.sessionsClosed(n));
                    await _load();
                  },
                  child: Text(l.sessionsCloseOthers),
                ),
              ),
          ],
        ),
      ),
    );
  }
}

/// «Пригласить» (`GET`/`POST /v1/me/referral`): условия от панели, свой код и ссылка `<кабинет>/invite/<код>`.
class InviteScreen extends StatefulWidget {
  const InviteScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<InviteScreen> createState() => _InviteScreenState();
}

class _InviteScreenState extends State<InviteScreen> {
  ReferralStatus? _status;
  String? _error;

  AppServices get s => widget.services;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  Future<void> _load() async {
    final l = AppLocalizations.of(context);
    try {
      final st = await s.account.guard('GET /v1/me/referral', s.api.referral);
      if (mounted) setState(() => _status = st);
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
  }

  Uri _link(String code) => s.account.cabinet.replace(path: '/invite/$code');

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final st = _status;
    return Scaffold(
      appBar: AppBar(title: Text(l.accountInvite)),
      body: ListView(
        padding: screenPadding(context, const EdgeInsets.all(16)),
        children: [
          if (_error != null) ErrorText(_error!),
          if (st == null && _error == null)
            const Center(child: CircularProgressIndicator()),
          if (st != null && !st.enabled)
            Text(l.inviteDisabled, key: const Key('invite-disabled')),
          if (st != null && st.enabled) ...[
            Text(l.inviteBonus(st.bonusDays)),
            const SizedBox(height: 8),
            Text(l.inviteStats(st.invited, st.rewarded)),
            const SizedBox(height: 16),
            if (st.code == null)
              FilledButton(
                key: const Key('invite-create'),
                onPressed: () async {
                  final r = await runAction(
                    context,
                    () => s.account.guard(
                      'POST /v1/me/referral',
                      s.api.createReferralCode,
                    ),
                  );
                  if (r != null && mounted) setState(() => _status = r);
                },
                child: Text(l.inviteCreate),
              )
            else ...[
              SelectableText(
                _link(st.code!).toString(),
                key: const Key('invite-link'),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  OutlinedButton(
                    onPressed: () async {
                      await Clipboard.setData(
                        ClipboardData(text: _link(st.code!).toString()),
                      );
                      s.showMessage(l.actionCopied);
                    },
                    child: Text(l.actionCopy),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    key: const Key('invite-share'),
                    onPressed: () => runAction(context, () async {
                      try {
                        await SharePlus.instance.share(
                          ShareParams(
                            text: l.inviteShareText(_link(st.code!).toString()),
                          ),
                        );
                      } on PlatformException catch (e) {
                        s.log.error('invite share failed', e);
                        s.showMessage(l.errorShareUnavailable);
                      }
                    }),
                    child: Text(l.inviteShare),
                  ),
                ],
              ),
            ],
          ],
        ],
      ),
    );
  }
}

enum _DeleteStep { intro, code, scheduled }

/// Удаление аккаунта самим пользователем (`/v1/me/deletion*`): последствия и срок от панели, подтверждение кодом из
/// письма, Telegram или 2FA; запланированное удаление можно отменить, пока устройства не отключены.
class DeleteAccountScreen extends StatefulWidget {
  const DeleteAccountScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<DeleteAccountScreen> createState() => _DeleteAccountScreenState();
}

class _DeleteAccountScreenState extends State<DeleteAccountScreen> {
  final _code = TextEditingController();
  var _step = _DeleteStep.intro;
  var _busy = false;
  SelfDeletion? _deletion;
  DeletionStart? _start;
  String? _error;

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    await _run(() async {
      final d = await a.guard('GET /v1/me/deletion', s.api.deletionStatus);
      _deletion = d;
      if (d != null && d.scheduled) _step = _DeleteStep.scheduled;
    });
  }

  Future<void> _run(Future<void> Function() f) async {
    final l = AppLocalizations.of(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await f();
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      _error = actionErrorText(l, e);
    }
    if (mounted) setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final d = _deletion;
    return Scaffold(
      appBar: AppBar(title: Text(l.accountDelete)),
      body: ListView(
        padding: screenPadding(context, const EdgeInsets.all(16)),
        children: [
          UpdateBanner(services: s),
          ...switch (_step) {
            _DeleteStep.intro => [
              if (_start == null)
                FilledButton(
                  key: const Key('delete-start'),
                  style: FilledButton.styleFrom(
                    backgroundColor: Theme.of(context).colorScheme.error,
                  ),
                  onPressed: _busy
                      ? null
                      : () => _run(() async {
                          _start = await a.guard(
                            'POST /v1/me/deletion/start',
                            () => s.api.startDeletion(lang: l.localeName),
                          );
                          _step = _DeleteStep.code;
                        }),
                  child: Text(l.actionContinue),
                ),
            ],
            _DeleteStep.code => [
              Text(
                l.deleteWarning(
                  formatDateTime(context, _start!.dueIfConfirmed),
                ),
                key: const Key('delete-warning'),
              ),
              const SizedBox(height: 12),
              Text(
                _start!.code == null
                    ? l.deleteCodeTwoFactor
                    : l.deleteCodeSent(_start!.code!.to),
              ),
              TextField(
                key: const Key('delete-code'),
                controller: _code,
                decoration: InputDecoration(labelText: l.deleteCodeLabel),
              ),
              const SizedBox(height: 12),
              FilledButton(
                key: const Key('delete-confirm'),
                style: FilledButton.styleFrom(
                  backgroundColor: Theme.of(context).colorScheme.error,
                ),
                onPressed: _busy
                    ? null
                    : () => _run(() async {
                        _deletion = await a.guard(
                          'POST /v1/me/deletion',
                          () => s.api.confirmDeletion(
                            request: _start!.code?.request,
                            code: _code.text.trim(),
                          ),
                        );
                        s.log.info('account deletion scheduled');
                        _step = _DeleteStep.scheduled;
                      }),
                child: Text(l.accountDelete),
              ),
            ],
            _DeleteStep.scheduled when d != null => [
              Text(
                l.deleteScheduled(formatDateTime(context, d.dueAt)),
                key: const Key('delete-scheduled'),
              ),
              const SizedBox(height: 12),
              if (d.started)
                Text(l.deleteStarted)
              else
                OutlinedButton(
                  key: const Key('delete-cancel'),
                  onPressed: _busy
                      ? null
                      : () => _run(() async {
                          await a.guard(
                            'DELETE /v1/me/deletion',
                            s.api.cancelDeletion,
                          );
                          s.log.info('account deletion cancelled');
                          s.showMessage(l.deleteCancelled);
                          _deletion = null;
                          _start = null;
                          _step = _DeleteStep.intro;
                        }),
                  child: Text(l.deleteCancel),
                ),
            ],
            _DeleteStep.scheduled => const [],
          },
          if (_error != null) ErrorText(_error!),
        ],
      ),
    );
  }
}
