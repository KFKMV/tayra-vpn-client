import 'dart:async';

import 'package:flutter/material.dart';
import 'package:intl/intl.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../theme/tayra_theme.dart';
import '../widgets/common.dart';
import 'devices_screen.dart';

/// Подписка и оплата (VPN-system docs/11, «Оплата из APK — через кабинет»): состояние, «действует до», оплаченные
/// периоды, устройства N из M, «автоматических списаний нет»; тарифы — только показ. «Оплатить» — одноразовая ссылка
/// входа в кабинет (`POST /v1/me/handoff`, `next=/checkout?plan_id=N&from=app`) в TWA (запасной путь — Custom Tab,
/// openCabinet); после оплаты кабинет возвращает в приложение по App Link `/app-return/payment` (app.dart). Без App
/// Links (Windows) подписка перечитывается, когда окно приложения снова в фокусе ([AppLifecycleState.resumed]).
///
/// Цены — в одной валюте: правила «валюта по языку или стране» у API нет (`GET /v1/plans` отдаёт все цены тарифа),
/// поэтому показывается валюта по умолчанию кабинета и сайта — [defaultCurrency]; у тарифа нет цены в ней — первая
/// цена в порядке панели, со строкой в журнале (docs/07-configuration.md, «Цены тарифов»). Курс не применяется.
class SubscriptionScreen extends StatefulWidget {
  const SubscriptionScreen({super.key, required this.services});

  final AppServices services;

  /// Валюта цен по умолчанию — та же, что у кабинета и сайта (`DEFAULT_CURRENCY`, VPN-system docs/18): там же
  /// пользователь и платит.
  static const defaultCurrency = 'USD';

  @override
  State<SubscriptionScreen> createState() => _SubscriptionScreenState();
}

class _SubscriptionScreenState extends State<SubscriptionScreen>
    with WidgetsBindingObserver {
  List<Plan>? _plans;
  String? _plansError;
  String? _error;

  /// Что уже записано в журнал (тариф периода без имени, тариф без цены в валюте по умолчанию) — по строке на код.
  final _logged = <String>{};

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

  /// Вернулись в окно приложения (Windows: из браузера после оплаты — ссылки App Link обратно нет): подписка заново.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed || s.platform.features.appLinks) {
      return;
    }
    s.log.info(
      'subscription: back in the app window (no app links on ${s.platform.features.name}): reading the subscription again',
    );
    unawaited(_load());
  }

  Future<void> _load() async {
    final l = AppLocalizations.of(context);
    if (mounted && _plansError != null) setState(() => _plansError = null);
    try {
      await a.refresh();
      if (mounted) setState(() => _error = null);
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
    try {
      final plans = await s.api.plans();
      if (mounted) {
        setState(() {
          _plans = plans;
          _plansError = null;
        });
      }
    } on ApiException catch (e) {
      s.log.warn('plans not loaded: ${e.code}');
      if (mounted) setState(() => _plansError = l.subscriptionPlansUnavailable);
    }
  }

  String _money(String lang, PlanPrice p, double v) =>
      NumberFormat.simpleCurrency(
        locale: lang,
        name: p.currency,
        decimalDigits: p.exponent,
      ).format(v);

  void _logOnce(String key, String line) {
    if (_logged.add(key)) s.log.warn(line);
  }

  /// Название тарифа, как в списке тарифов: «1 месяц» или «30 дней».
  String _planTitle(AppLocalizations l, Plan p) => p.months != null
      ? l.subscriptionMonths(p.months!)
      : l.subscriptionDays(p.periodDays);

  /// Название тарифа периода по коду из `GET /v1/plans`. Тарифы ещё грузятся — код без записи (сейчас придут); не
  /// загрузились или такого кода в них нет (тариф убран из продажи) — код как есть и строка в журнале.
  String _periodPlan(AppLocalizations l, String code) {
    final plans = _plans;
    if (plans == null && _plansError == null) return code;
    final plan = plans?.where((x) => x.code == code).firstOrNull;
    if (plan != null) return _planTitle(l, plan);
    _logOnce(
      'period:$code',
      plans == null
          ? 'paid period plan "$code" is shown by its code: the plans are not loaded'
          : 'paid period plan "$code" is not among the plans on sale: shown by its code',
    );
    return code;
  }

  /// Цена тарифа для показа: в [SubscriptionScreen.defaultCurrency], иначе — первая по порядку панели (строка в
  /// журнале). Цен нет — null (тариф показывается без цены, строка в журнале).
  PlanPrice? _price(Plan p) {
    for (final pr in p.prices) {
      if (pr.currency == SubscriptionScreen.defaultCurrency) return pr;
    }
    final first = p.prices.firstOrNull;
    _logOnce(
      'price:${p.code}',
      first == null
          ? 'plan ${p.code} has no prices'
          : 'plan ${p.code} has no ${SubscriptionScreen.defaultCurrency} price: shown in ${first.currency}, '
                'the first currency of the panel',
    );
    return first;
  }

  /// Строка цены: цена, в месяц (у тарифа больше месяца) и скидка — только ненулевая.
  String _priceLine(AppLocalizations l, String lang, Plan p) {
    final pr = _price(p);
    return [
      l.subscriptionPlanDevices(p.devices),
      if (pr != null) ...[
        _money(lang, pr, pr.value),
        if (pr.perMonthValue != null && (p.months ?? 1) > 1)
          l.subscriptionPerMonth(_money(lang, pr, pr.perMonthValue!)),
        if (pr.discountPercent case final d? when d > 0)
          l.subscriptionDiscount(d),
      ],
    ].join(' · ');
  }

  /// Текущий оплаченный период (`state: current` панели) — для названия тарифа и полосы остатка.
  PeriodRow? _current(SubscriptionView sub) =>
      sub.periods.where((p) => p.state == 'current').firstOrNull;

  /// «Осталось N дней» до конца подписки (округление вверх: 2,1 дня — «3 дня»); меньше суток — «меньше суток».
  String _left(AppLocalizations l, DateTime until) {
    final left = until.difference(DateTime.now());
    if (left.inHours < 24) return l.subscriptionLessThanDay;
    final days = (left.inMinutes / (24 * 60)).ceil();
    return l.subscriptionDaysLeft(days);
  }

  /// Сводка наверху: состояние, сколько осталось, полоса остатка текущего периода, тариф и устройства.
  Widget _summary(AppLocalizations l, SubscriptionView sub) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final until = sub.expiresAt;
    final live =
        until != null &&
        until.isAfter(DateTime.now()) &&
        (sub.status == SubscriptionView.statusActive ||
            sub.status == SubscriptionView.statusTrial);
    final current = _current(sub);
    double? share;
    if (live && current != null) {
      // Полоса — остаток текущего периода (следующие оплаченные периоды — в списке ниже).
      final total = current.endsAt.difference(current.startsAt).inSeconds;
      final rest = current.endsAt.difference(DateTime.now()).inSeconds;
      share = total <= 0 ? null : (rest / total).clamp(0.0, 1.0);
    }
    return Card(
      key: const Key('subscription-summary'),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  live ? Icons.verified_outlined : Icons.error_outline,
                  color: live ? accentText(scheme) : scheme.error,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    _status(l, sub),
                    key: const Key('subscription-status'),
                    style: theme.textTheme.titleMedium,
                  ),
                ),
              ],
            ),
            if (live) ...[
              const SizedBox(height: 12),
              Text(
                _left(l, until),
                key: const Key('subscription-left'),
                style: theme.textTheme.headlineSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              if (share != null) ...[
                const SizedBox(height: 8),
                ClipRRect(
                  borderRadius: BorderRadius.circular(4),
                  child: LinearProgressIndicator(value: share, minHeight: 6),
                ),
              ],
            ],
            if (current != null) ...[
              const SizedBox(height: 12),
              Text(
                l.subscriptionCurrentPlan(_periodPlan(l, current.plan)),
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: scheme.onSurfaceVariant,
                ),
              ),
            ],
            // Лишние устройства занимают места: список — рядом, там их можно удалить.
            if (sub.plan case final plan?)
              ListTile(
                key: const Key('open-devices'),
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.devices_outlined),
                title: Text(
                  l.subscriptionDevices(sub.devicesUsed, plan.devices),
                ),
                subtitle: Text(l.subscriptionDevicesManage),
                trailing: const Icon(Icons.chevron_right),
                onTap: _openDevices,
              ),
          ],
        ),
      ),
    );
  }

  void _openDevices() => Navigator.of(
    context,
  ).push(MaterialPageRoute<void>(builder: (_) => DevicesScreen(services: s)));

  String _status(AppLocalizations l, SubscriptionView sub) {
    final until = sub.expiresAt;
    switch (sub.status) {
      case SubscriptionView.statusActive when until != null:
        return l.subscriptionStatusActive(formatDate(context, until));
      case SubscriptionView.statusTrial when until != null:
        return l.subscriptionStatusTrial(formatDate(context, until));
      case SubscriptionView.statusExpired:
        return l.subscriptionStatusExpired;
      case '':
        return l.subscriptionStatusNone;
    }
    s.log.warn('unknown subscription status "${sub.status}"');
    return l.subscriptionStatusUnknown(sub.status);
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final lang = l.localeName;
    return Scaffold(
      appBar: AppBar(title: Text(l.subscriptionTitle)),
      body: ListenableBuilder(
        listenable: a,
        builder: (context, _) {
          final sub = a.subscription;
          return RefreshIndicator(
            onRefresh: _load,
            child: ListView(
              padding: screenPadding(context, const EdgeInsets.all(16)),
              children: [
                UpdateBanner(services: s),
                // Оплата — в кабинете по одноразовой ссылке на его основном адресе (cabinet_url панели).
                ApiRouteNote(services: s, browserHint: true),
                if (_error != null) ErrorText(_error!),
                if (sub == null && _error == null)
                  const Center(child: CircularProgressIndicator()),
                if (sub != null) ...[
                  _summary(l, sub),
                  if (sub.vpnBlocked)
                    NoticeCard(text: l.errorsVpnSuspended, critical: true),
                  if (sub.periods.isNotEmpty) ...[
                    const SizedBox(height: 16),
                    Text(
                      l.subscriptionPeriodsTitle,
                      style: Theme.of(context).textTheme.titleSmall,
                    ),
                    for (final p in sub.periods)
                      ListTile(
                        dense: true,
                        title: Text(
                          l.subscriptionPeriod(
                            _periodPlan(l, p.plan),
                            formatDate(context, p.startsAt),
                            formatDate(context, p.endsAt),
                          ),
                        ),
                      ),
                  ],
                  const SizedBox(height: 8),
                  Text(
                    l.subscriptionNoAutorenew,
                    key: const Key('no-autorenew'),
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
                const SizedBox(height: 24),
                Text(
                  l.subscriptionPlansTitle,
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                Text(
                  l.subscriptionPayHint,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                const SizedBox(height: 8),
                // Тарифы грузятся (через VPN ответ панели может идти до 20 с на адрес) — видно, что идёт загрузка.
                if (_plans == null && _plansError == null)
                  const Padding(
                    key: Key('plans-loading'),
                    padding: EdgeInsets.all(16),
                    child: Center(child: CircularProgressIndicator()),
                  ),
                if (_plansError != null) ...[
                  ErrorText(_plansError!),
                  Wrap(
                    spacing: 8,
                    children: [
                      FilledButton.tonal(
                        key: const Key('plans-retry'),
                        onPressed: () => unawaited(_load()),
                        child: Text(l.actionRetry),
                      ),
                      OutlinedButton(
                        onPressed: () =>
                            openCabinet(context, s, next: '/plans'),
                        child: Text(l.actionOpenCabinet),
                      ),
                    ],
                  ),
                ],
                for (final p in _plans ?? const <Plan>[])
                  Card(
                    child: ListTile(
                      key: Key('plan-${p.id}'),
                      title: Text(_planTitle(l, p)),
                      subtitle: Text(_priceLine(l, lang, p)),
                      trailing: FilledButton(
                        key: Key('pay-${p.id}'),
                        onPressed: () => openCabinet(
                          context,
                          s,
                          next: '/checkout?plan_id=${p.id}&from=app',
                        ),
                        child: Text(l.subscriptionPay),
                      ),
                    ),
                  ),
              ],
            ),
          );
        },
      ),
    );
  }
}
