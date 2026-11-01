// Подписка, пробный период и тарифы — схемы OpenAPI VPN-system (SubscriptionView, PeriodRow, TrialAvailability,
// TrialStarted, Plan, PlanPrice). Оплата — в кабинете по одноразовой ссылке (`POST /v1/me/handoff`), в приложении
// тарифы только показываются (VPN-system docs/11, «Оплата из APK — через кабинет»).

import 'json_reader.dart';

/// Тариф действующего периода (`ViewPlan`).
class ViewPlan {
  ViewPlan({required this.code, required this.tier, required this.devices});

  factory ViewPlan.fromJson(JsonReader r) => ViewPlan(
    code: r.string('code'),
    tier: r.optString('tier'),
    devices: r.integer('devices'),
  );

  final String code;
  final String? tier;

  /// Сколько устройств в тарифе.
  final int devices;
}

/// Оплаченный период (`PeriodRow`).
class PeriodRow {
  PeriodRow({
    required this.plan,
    required this.tier,
    required this.devices,
    required this.state,
    required this.startsAt,
    required this.endsAt,
    required this.overLimitDevices,
  });

  factory PeriodRow.fromJson(JsonReader r) => PeriodRow(
    plan: r.string('plan'),
    tier: r.optString('tier'),
    devices: r.integer('devices'),
    state: r.string('state'),
    startsAt: r.dateTime('starts_at'),
    endsAt: r.dateTime('ends_at'),
    overLimitDevices: r.integer('over_limit_devices'),
  );

  final String plan;
  final String? tier;
  final int devices;

  /// `current`, `next` … или незнакомое (показывается как есть).
  final String state;
  final DateTime startsAt;
  final DateTime endsAt;
  final int overLimitDevices;
}

/// Можно ли включить пробный период (`TrialAvailability`).
class TrialAvailability {
  TrialAvailability({required this.available, required this.reason});

  factory TrialAvailability.fromJson(JsonReader r) => TrialAvailability(
    available: r.boolean('available'),
    reason: r.optString('reason'),
  );

  final bool available;

  /// `vpn_blocked`, `used`, `mailbox_used`, `telegram_used`, `device_used` или незнакомое; null — можно.
  final String? reason;
}

/// Подписка и расписание периодов (`GET /v1/subscription`).
class SubscriptionView {
  SubscriptionView({
    required this.status,
    required this.vpnBlocked,
    required this.expiresAt,
    required this.currentUntil,
    required this.plan,
    required this.devicesUsed,
    required this.periods,
    required this.trial,
  });

  factory SubscriptionView.fromJson(JsonReader r) => SubscriptionView(
    status: r.string('status'),
    vpnBlocked: r.boolean('vpn_blocked'),
    expiresAt: r.optDateTime('expires_at'),
    currentUntil: r.optDateTime('current_until'),
    plan: r.has('plan') ? ViewPlan.fromJson(r.object('plan')) : null,
    devicesUsed: r.integer('devices_used'),
    periods: r.objects('periods', PeriodRow.fromJson),
    trial: TrialAvailability.fromJson(r.object('trial')),
  );

  /// `active`, `trial`, `expired`; `""` — подписки нет.
  final String status;
  final bool vpnBlocked;

  /// Конец всех оплаченных периодов.
  final DateTime? expiresAt;

  /// Конец текущего периода.
  final DateTime? currentUntil;
  final ViewPlan? plan;
  final int devicesUsed;
  final List<PeriodRow> periods;
  final TrialAvailability trial;

  static const statusActive = 'active';
  static const statusTrial = 'trial';
  static const statusExpired = 'expired';

  /// Подписка действует (платная или пробная).
  bool get active => status == statusActive || status == statusTrial;
}

/// Пробный период включён (`TrialStarted`).
class TrialStarted {
  TrialStarted({required this.status, required this.expiresAt});

  factory TrialStarted.fromJson(JsonReader r) => TrialStarted(
    status: r.string('status'),
    expiresAt: r.dateTime('expires_at'),
  );

  final String status;
  final DateTime expiresAt;
}

/// Цена тарифа в одной валюте (`PlanPrice`): сумма в младших единицах, `exponent` знаков после запятой.
class PlanPrice {
  PlanPrice({
    required this.currency,
    required this.amount,
    required this.exponent,
    required this.perMonth,
    required this.discountPercent,
  });

  factory PlanPrice.fromJson(JsonReader r) => PlanPrice(
    currency: r.string('currency'),
    amount: r.integer('amount'),
    exponent: r.integer('exponent'),
    perMonth: r.optInt('per_month'),
    discountPercent: r.optInt('discount_percent'),
  );

  final String currency;
  final int amount;
  final int exponent;
  final int? perMonth;
  final int? discountPercent;

  /// Сумма как число (для форматирования `intl` на языке пользователя).
  double get value => amount / _pow10(exponent);
  double? get perMonthValue =>
      perMonth == null ? null : perMonth! / _pow10(exponent);

  static int _pow10(int e) {
    var v = 1;
    for (var i = 0; i < e; i++) {
      v *= 10;
    }
    return v;
  }
}

/// Тариф (`Plan`).
class Plan {
  Plan({
    required this.id,
    required this.code,
    required this.tier,
    required this.months,
    required this.periodDays,
    required this.devices,
    required this.family,
    required this.prices,
  });

  factory Plan.fromJson(JsonReader r) => Plan(
    id: r.integer('id'),
    code: r.string('code'),
    tier: r.optString('tier'),
    months: r.optInt('months'),
    periodDays: r.integer('period_days'),
    devices: r.integer('devices'),
    family: r.boolean('family'),
    prices: r.objects('prices', PlanPrice.fromJson),
  );

  final int id;
  final String code;
  final String? tier;
  final int? months;
  final int periodDays;
  final int devices;
  final bool family;
  final List<PlanPrice> prices;
}
