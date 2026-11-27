import 'dart:async';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../account/protocols.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../reports/block_report_intake.dart';
import '../settings/local_settings.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import '../widgets/other_owner_card.dart';
import 'always_on_dialog.dart';
import 'places_screen.dart';
import 'protocol_sheet.dart';
import 'settings_screen.dart';
import 'subscription_screen.dart';
import 'support_screen.dart';
import 'switch_log_screen.dart';
import 'update_screen.dart';
import 'vpn_permission_intro.dart';

/// Главный экран сверху вниз (VPN-system docs/19, «Главный экран»): место, кнопка подключения с состоянием, местом
/// текущего входа («🇫🇮 Финляндия · Хельсинки», [connectedPlace]) и временем,
/// протокол под кнопкой («Авто · сейчас VLESS Reality»). Над ними — плашки: обязательное обновление, «Доступно
/// обновление X» (подписанный список версий), доступ приостановлен, подписка
/// закончилась, сообщения ленты (`over_device_limit`, `pin_unavailable`), запрос журнала поддержкой, переход «Авто» с
/// причиной и «Вернуть». Отказ выбранного протокола — «Авто» и «Другой протокол»; выбранного места — место «Авто».
class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    required this.services,
    required this.onSignOut,
  });

  final AppServices services;
  final Future<void> Function() onSignOut;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  /// Журналы, в которые уже записана строка «итоги проверок блокировки не запрашиваются» (платформа без них,
  /// [PlatformFeatures.blockReports]): один раз за запуск приложения, а не при каждом обновлении экрана.
  static final _blockReportsOffNoted = Expando<bool>('block reports off noted');

  /// Последняя записанная в журнал заметка о месте текущего входа ([connectedPlace]): экран перестраивается при каждом
  /// состоянии службы, строка пишется один раз на вход, а не при каждом перестроении.
  String? _placeNoteLogged;

  /// «Подключить» нажато, интерфейс готовит ленту (запрос службы по ETag, ключ WireGuard, запасной путь через клиент
  /// API), а команды службе ещё не было. Запрос может идти до тайм-аута каждого адреса подписок: на экране —
  /// «Подключаемся: получаем параметры подключения…» и кнопка недоступна (без этого нажатие выглядело как зависание, а
  /// второе нажатие запускало второе подключение).
  var _preparing = false;

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_refresh()));
  }

  /// Профиль, подписка, устройство, лента, места и описание настроек; затем — очередь отчётов о блокировках.
  /// Каждая часть — отдельно: отказ одной (строка в журнале) не мешает остальным.
  Future<void> _refresh() async {
    final lang = AppLocalizations.of(context).localeName;
    Future<void> part(String what, Future<void> Function() f) async {
      try {
        await f();
      } on SessionLost {
        rethrow;
      } on ApiException catch (e) {
        s.log.warn('home: $what not refreshed: ${e.code}');
      }
    }

    try {
      await part('account', a.refresh);
      await part('feed', a.refreshFeed);
      await part('servers', () => a.loadServers(lang: lang));
      await part('settings', () => a.loadSpecs(lang: lang));
    } on SessionLost {
      return;
    }
    // Итоги проверок блокировки от службы — в очередь отчётов, затем очередь — на панель (S10). Нет проверок
    // блокировок у службы платформы (Windows) — итоги не запрашиваются: строка журнала один раз за запуск.
    if (s.platform.features.blockReports) {
      final setting = a.deviceInfo?.settings['block_reports'];
      await BlockReportIntake(s.vpn, s.reports, s.log).take(
        deviceId: a.device?.id,
        feed: a.feed,
        reportsOn: setting is bool ? setting : null,
      );
    } else if (_blockReportsOffNoted[s.log] != true) {
      _blockReportsOffNoted[s.log] = true;
      s.log.info(
        'block reports: not taken from the vpn service: ${s.platform.features.name} has no block checks in the service (in the plan)',
      );
    }
    final r = await s.reports.flush(s.api);
    if (r.sent + r.dropped > 0) {
      s.log.info(
        'block reports: ${r.sent} sent, ${r.dropped} dropped, ${r.left} left',
      );
    }
  }

  Future<void> _toggle(VpnStatus status) async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    final active =
        status.state != VpnStateKind.disconnected &&
        status.state != VpnStateKind.failed;
    if (!active) setState(() => _preparing = true);
    try {
      if (active) {
        // Постоянная VPN Android без паузы — сначала предупреждение (always_on_dialog.dart).
        if (await confirmDisconnect(context, s)) {
          // Строка журнала: служба пишет только «disconnect requested», а кто его попросил — видно здесь (кнопка экрана,
          // трей, другой пользователь Windows).
          s.log.info('vpn disconnect: the home screen button');
          await s.vpn.disconnect();
        }
      } else {
        await _connect(l, messenger);
      }
    } on SessionLost {
      return;
    } on VpnCommandError catch (e) {
      if (!active) await s.vpn.recordConnectFailure(e.code);
      messenger.showSnackBar(
        SnackBar(
          content: Text(errorText(l, code: e.code, message: e.message)),
        ),
      );
    } finally {
      if (!active && mounted) setState(() => _preparing = false);
    }
  }

  /// «Отключить», пока kill switch держит без туннеля: служба снимает фильтры (docs/08, «Kill switch»).
  Future<void> _disconnectHold() async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    try {
      s.log.info('vpn disconnect: the home screen while the kill switch holds');
      await s.vpn.disconnect();
    } on VpnCommandError catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(vpnErrorText(l, e.code))));
    }
  }

  /// «Подключить»: лента — свежая по ETag (заодно ключ WireGuard, если лента его ждёт); не обновилась — служба берёт
  /// сохранённую (строка в журнале). Ленты у службы нет совсем — запасной путь: интерфейс берёт ленту своим клиентом
  /// API и передаёт службе, подключение — один раз с ней ([AccountController.handFeedToService]); не вышло — текст
  /// ошибки. Вход выбирает служба.
  Future<void> _connect(
    AppLocalizations l,
    ScaffoldMessengerState messenger,
  ) async {
    final sw = Stopwatch()..start();
    try {
      await a.refreshFeed();
    } on ApiException catch (e) {
      if (a.feedBody != null) {
        s.log.warn(
          'feed not refreshed before connecting (${e.code}): the vpn service uses the saved one',
        );
      } else if (!await a.handFeedToService(e.code)) {
        await s.vpn.recordConnectFailure(e.code);
        messenger.showSnackBar(SnackBar(content: Text(apiErrorText(l, e))));
        return;
      }
    }
    // Сколько ждала лента до команды службе: долгое ожидание на телефоне видно в журнале, а не только как «зависло».
    s.log.info(
      'connect: the feed was prepared in ${sw.elapsedMilliseconds} ms before the vpn service command',
    );
    if (a.feedBody == null) {
      throw VpnCommandError('feed_missing', 'there is no native-v1 feed yet');
    }
    // Перед системным окном разрешения VPN — пояснение (только если окно будет); «Отмена» — не подключаемся.
    if (!mounted) {
      s.log.warn('connect cancelled: the home screen was closed');
      return;
    }
    // Лента готова: дальше — окно разрешения или команда службе, у которой своё состояние «Подключаемся…».
    setState(() => _preparing = false);
    if (!await showVpnPermissionIntroIfNeeded(context, s)) return;
    await s.vpn.connect();
  }

  /// Отказ выбранного протокола: «Авто» — настройка `protocol=auto` на панели, новая лента и подключение заново.
  Future<void> _useAutoProtocol() async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    final ok = await runAction(
      context,
      () => a.updateSettings({'protocol': protocolAuto}),
      settingTitle: a.settingTitle,
    );
    if (ok == null || !mounted) return;
    await _connectAfterChoice(l, messenger);
  }

  /// В выбранном месте ничего не отвечает: место «Авто» (`POST /v1/devices/exit`), новая лента и подключение заново.
  Future<void> _useAutoPlace() async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    final ok = await runAction(context, () async {
      await a.changePlace();
      return true;
    });
    if (ok == null || !mounted) return;
    await _connectAfterChoice(l, messenger);
  }

  Future<void> _connectAfterChoice(
    AppLocalizations l,
    ScaffoldMessengerState messenger,
  ) async {
    setState(() => _preparing = true);
    try {
      await _connect(l, messenger);
    } on VpnCommandError catch (e) {
      await s.vpn.recordConnectFailure(e.code);
      messenger.showSnackBar(
        SnackBar(
          content: Text(errorText(l, code: e.code, message: e.message)),
        ),
      );
    } finally {
      if (mounted) setState(() => _preparing = false);
    }
  }

  Future<void> _revert() async {
    try {
      await s.vpn.revert();
    } on VpnCommandError catch (e) {
      s.log.warn('revert failed: ${e.code}');
    }
  }

  /// «VLESS Reality · Нюрнберг» — подпись протокола и место на языке интерфейса.
  String _variantTitle(
    String label,
    String? country,
    String? city,
    String lang,
  ) {
    if (country == null || country.isEmpty) return label;
    return '$label · ${a.placeName(country, city, lang)}';
  }

  /// «Подключить и повторить»: VPN по сохранённой ленте, затем запросы к API через туннель ([ApiRoute]).
  Future<void> _rescue() async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    try {
      // Как в [_connect]: пояснение перед системным окном разрешения VPN; «Отмена» — не подключаемся.
      if (!await showVpnPermissionIntroIfNeeded(context, s)) return;
      await s.route.connectAndRetry();
    } on VpnCommandError catch (e) {
      messenger.showSnackBar(
        SnackBar(
          content: Text(errorText(l, code: e.code, message: e.message)),
        ),
      );
    }
  }

  void _push(Widget Function() page) =>
      Navigator.of(context)
          .push(MaterialPageRoute<void>(builder: (_) => page()));

  String _placeLabel(AppLocalizations l) {
    final exit = a.deviceInfo?.exit;
    if (exit == null) return l.homePlaceAuto;
    final flag = flagOf(exit.country);
    final name = a.placeName(exit.country, exit.city, l.localeName);
    return flag.isEmpty ? name : '$flag $name';
  }

  /// Строка места текущего входа под состоянием; заметка (нет города, нет страны, входа нет в ленте) — в журнал один
  /// раз на вход.
  String? _connectedPlaceLine(VpnVariant now, String lang) {
    final p = connectedPlace(
      now,
      a.feed,
      countryName: a.countryName,
      cityName: (country, city) => a.placeName(country, city, lang),
      lang: lang,
    );
    final note = p.note;
    if (note != null && note != _placeNoteLogged) {
      s.log.warn('home: $note');
    }
    _placeNoteLogged = note;
    return p.line;
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(l.appTitle),
        actions: [
          IconButton(
            key: const Key('open-subscription'),
            tooltip: l.homeSubscription,
            icon: const Icon(Icons.card_membership_outlined),
            onPressed: () => _push(() => SubscriptionScreen(services: s)),
          ),
          IconButton(
            key: const Key('open-settings'),
            tooltip: l.settingsTitle,
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => _push(
              () => SettingsScreen(services: s, onSignOut: widget.onSignOut),
            ),
          ),
        ],
      ),
      body: ListenableBuilder(
        listenable: Listenable.merge([a, s.vpn, s.vpn.owner, s.route]),
        builder: (context, _) {
          final status = s.vpn.value;
          // Windows: VPN этого компьютера настроил другой пользователь Windows — ему и управлять (docs/08, «Владелец
          // устройства и другие пользователи Windows»); здесь — только состояние.
          final otherOwner = s.vpn.owner.value == VpnOwner.other;
          final active =
              status.state != VpnStateKind.disconnected &&
              status.state != VpnStateKind.failed;
          final preparing = _preparing && !active;
          final feed = a.feed;
          // Подписка закончилась или VPN приостановлен: подключаться нечем — «Подключить» недоступна, а причину и
          // действие объясняет карточка сверху («Подписка закончилась» / «VPN приостановлен»). Красная ошибка
          // прошлой попытки (нет подходящего сервера) здесь сбивала с толку: это не сбой (полевой скриншот
          // 30.10.2026). Уже поднятый туннель отключить можно.
          final noAccess =
              !active &&
              (a.vpnBlocked ||
                  (a.subscription != null && !a.active) ||
                  (feed != null && !feed.active));
          final since = status.connectedSinceMillis;
          final protocol = a.protocol;
          final now = currentVariant(status);
          final sw = status.lastSwitch;
          final showSwitch =
              status.revertible &&
              sw != null &&
              sw.reason == 'check_failed' &&
              sw.result == 'ok' &&
              sw.fromLabel != null &&
              sw.toLabel != null &&
              (status.state == VpnStateKind.connected ||
                  status.state == VpnStateKind.checking);
          return RefreshIndicator(
            onRefresh: _refresh,
            child: ListView(
              padding: screenPadding(context, const EdgeInsets.all(24)),
              children: [
                UpdateBanner(services: s),
                UpdateAvailableBanner(services: s),
                // API не отвечает: «Сервис недоступен из этой сети» с «Подключить и повторить»; если служба видит, что
                // соединения закрывает программа на компьютере (kill switch другого VPN), — это объяснение вместо
                // него (direct_tcp_blocked, docs/05-errors.md), «Подключить и повторить» — если есть сохранённая лента.
                if (s.route.offered || s.route.blockedLocally)
                  NoticeCard(
                    key: const Key('api-rescue'),
                    text: s.route.blockedLocally
                        ? errorText(
                            l,
                            code: 'direct_tcp_blocked',
                            message: 'tcp is blocked on this computer',
                            params: {
                              'programs':
                                  s.vpn.directNet.value?.blockers.join(', ') ??
                                  '',
                            },
                          )
                        : l.homeApiUnreachable,
                    critical: true,
                    action: s.route.offered ? l.actionConnectAndRetry : null,
                    onAction: s.route.offered ? _rescue : null,
                  ),
                ApiRouteNote(services: s),
                // Другой пользователь Windows настроил VPN: пояснение, а когда kill switch держит без туннеля — ещё и
                // «Отключить» (решение 01.11.2026, other_owner_card.dart).
                if (otherOwner) OtherOwnerCard(services: s),
                if (a.vpnBlocked)
                  NoticeCard(
                    key: const Key('suspended'),
                    text: l.errorsVpnSuspended,
                    critical: true,
                    action: a.config?.supportContact == null
                        ? null
                        : l.actionContactSupport,
                    onAction: () => runAction(
                      context,
                      () => s.platform.openExternal(
                        a.config!.supportContact!.url,
                      ),
                    ),
                  )
                else if (a.subscription != null && !a.active)
                  NoticeCard(
                    key: const Key('expired'),
                    text: l.setupExpired,
                    action: l.actionRenew,
                    onAction: () =>
                        _push(() => SubscriptionScreen(services: s)),
                  ),
                if (feed != null && feed.overDeviceLimit)
                  NoticeCard(
                    key: const Key('over-limit'),
                    text: l.homeOverDeviceLimit,
                    critical: true,
                    action: l.actionManageDevices,
                    onAction: () => openCabinet(context, s, next: '/devices'),
                  ),
                if (feed != null && feed.pinUnavailable)
                  NoticeCard(
                    key: const Key('pin-unavailable'),
                    text: l.homePinUnavailable,
                    action: l.placesTitle,
                    onAction: () => _push(() => PlacesScreen(services: s)),
                  ),
                if (showSwitch)
                  NoticeCard(
                    key: const Key('switch-notice'),
                    text: l.homeSwitched(
                      _variantTitle(
                        sw.fromLabel!,
                        sw.fromCountry,
                        sw.fromCity,
                        l.localeName,
                      ),
                      _variantTitle(
                        sw.toLabel!,
                        sw.toCountry,
                        sw.toCity,
                        l.localeName,
                      ),
                    ),
                    action: l.actionRevert,
                    onAction: _revert,
                  ),
                if (a.me?.diagnosticsRequest != null)
                  NoticeCard(
                    key: const Key('diagnostics-request'),
                    text: l.homeDiagnosticsRequest,
                    action: l.settingsSupport,
                    onAction: () => _push(() => SupportScreen(services: s)),
                  ),
                Card(
                  child: ListTile(
                    key: const Key('open-places'),
                    title: Text(l.homePlace),
                    subtitle: Text(
                      _placeLabel(l),
                      key: const Key('place-label'),
                    ),
                    trailing: const Icon(Icons.chevron_right),
                    onTap: () => _push(() => PlacesScreen(services: s)),
                  ),
                ),
                const SizedBox(height: 32),
                Center(
                  child: SizedBox.square(
                    dimension: 160,
                    child: FilledButton(
                      key: const Key('vpn-toggle'),
                      style: FilledButton.styleFrom(
                        shape: const CircleBorder(),
                      ),
                      onPressed: preparing || noAccess || otherOwner
                          ? null
                          : () => _toggle(status),
                      child: preparing
                          ? const CircularProgressIndicator(
                              key: Key('vpn-preparing'),
                            )
                          : Text(
                              active ? l.vpnDisconnect : l.vpnConnect,
                              textAlign: TextAlign.center,
                            ),
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  preparing
                      ? l.vpnStateConnectingFeed
                      : pausedLine(l, status) != null
                      ? l.homePaused
                      : handedOverShown(status)
                      ? l.vpnStateHandedOver
                      : _stateText(l, status.state, status.connectStep),
                  textAlign: TextAlign.center,
                  key: const Key('vpn-state'),
                ),
                // VPN передан другому приложению (onRevoke): не ошибка — что случилось и что «Подключить» вернёт VPN.
                if (handedOverShown(status))
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      l.homeHandedOver,
                      key: const Key('vpn-handed-over'),
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
                // Пауза при постоянной VPN: что с трафиком и куда идти, чтобы выключить постоянную VPN; подсказка — чем
                // её заменить, чтобы другие VPN запускались.
                if (pausedLine(l, status) case final paused?) ...[
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      paused,
                      key: const Key('vpn-paused'),
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      alwaysOnHint(
                        l,
                        connectOnBoot: s.settings.toggle(connectOnBootKey),
                      ),
                      key: const Key('vpn-always-on-hint'),
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
                  Center(
                    child: TextButton(
                      key: const Key('vpn-paused-settings'),
                      onPressed: () =>
                          runAction(context, s.platform.openVpnSettings),
                      child: Text(l.leakOpenSettings),
                    ),
                  ),
                ],
                // Куда подключились: флаг, страна и город текущего входа (при «Авто» — фактическое место).
                if (now != null)
                  if (_connectedPlaceLine(now, l.localeName) case final place?)
                    Text(
                      place,
                      key: const Key('vpn-place'),
                      textAlign: TextAlign.center,
                    ),
                // Время подключения обновляется раз в секунду только в своём виджете, а не всем экраном.
                if (since != null) ElapsedTime(sinceMillis: since),
                // Windows: kill switch держит без туннеля после отказа (состояние failed, кнопка выше — «Подключить»):
                // «Отключить» снимает блокировку — строка «Нажмите «Отключить»» ниже ведёт сюда.
                if (!active && !otherOwner && isKillSwitchHold(status.hold))
                  Center(
                    child: OutlinedButton(
                      key: const Key('vpn-hold-disconnect'),
                      onPressed: preparing ? null : _disconnectHold,
                      child: Text(l.vpnDisconnect),
                    ),
                  ),
                if (blockingLine(l, status) case final block?)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      block.$1,
                      key: const Key('vpn-blocking'),
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: block.$2
                            ? Theme.of(context).colorScheme.error
                            : null,
                      ),
                    ),
                  ),
                // Правила приложений ленты — пакеты Android: на Windows не действуют, строки нет.
                if (s.platform.features.perAppRules)
                  if (appsLine(l, a.feed) case final apps?)
                    Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Text(
                        apps,
                        key: const Key('vpn-apps'),
                        textAlign: TextAlign.center,
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ),
                const SizedBox(height: 8),
                Center(
                  child: TextButton.icon(
                    key: const Key('open-protocols'),
                    iconAlignment: IconAlignment.end,
                    icon: const Icon(Icons.expand_more),
                    // «Авто» и закреплённый протокол — разными словами: «Авто» у места не значит «Авто» у протокола
                    // (полевой случай 26.10.2026: закреплённый протокол приняли за «Авто»).
                    label: Text(
                      protocolLabel(
                        l,
                        protocol,
                        now?.profileLabel,
                        a.protocolTitle,
                      ),
                      key: const Key('protocol-label'),
                    ),
                    onPressed: () => showProtocolSheet(context, s),
                  ),
                ),
                if (!preparing &&
                    !noAccess &&
                    status.state == VpnStateKind.failed &&
                    status.errorCode != null) ...[
                  const SizedBox(height: 16),
                  Text(
                    vpnErrorText(l, status.errorCode!),
                    key: const Key('vpn-error'),
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                  // Итог проверок блокировки этого подключения (служба, BlockChecks.kt): что, похоже, блокирует сеть,
                  // и что сделать. Приходит через несколько секунд после отказа — проверки его не задерживают.
                  if (status.blockCheck case final b?) ...[
                    const SizedBox(height: 8),
                    Text(
                      '${blockVerdictText(l, b.verdict)}. ${blockAdviceText(l, b.verdict)}',
                      key: const Key('vpn-block-check'),
                      textAlign: TextAlign.center,
                    ),
                  ],
                  if (status.action == ManualAction.pickProtocol)
                    Wrap(
                      alignment: WrapAlignment.center,
                      children: [
                        TextButton(
                          key: const Key('vpn-protocol-auto'),
                          onPressed: _useAutoProtocol,
                          child: Text(l.actionProtocolAuto),
                        ),
                        TextButton(
                          key: const Key('vpn-other-protocol'),
                          onPressed: () => showProtocolSheet(context, s),
                          child: Text(l.actionOtherProtocol),
                        ),
                      ],
                    )
                  else if (status.action == ManualAction.pickPlaceAuto)
                    Center(
                      child: TextButton(
                        key: const Key('vpn-place-auto'),
                        onPressed: _useAutoPlace,
                        child: Text(l.actionPlaceAuto),
                      ),
                    )
                  else if (_actionText(l, status.action) case final action?)
                    Center(
                      child: TextButton(
                        onPressed: () => _toggle(status),
                        child: Text(action),
                      ),
                    ),
                ],
                // Журнал переключений ведёт «Авто» службы Android; у службы Windows его пока нет (docs/08).
                if (s.platform.features.switchLog)
                  Center(
                    child: TextButton(
                      key: const Key('open-switch-log'),
                      onPressed: () =>
                          _push(() => SwitchLogScreen(services: s)),
                      child: Text(l.switchLogTitle),
                    ),
                  ),
                if (!status.serviceBound) ...[
                  const SizedBox(height: 16),
                  Text(
                    l.vpnServiceUnavailable,
                    key: const Key('vpn-unbound'),
                    textAlign: TextAlign.center,
                  ),
                ],
              ],
            ),
          );
        },
      ),
    );
  }

  /// Текст состояния; при подключении — с шагом службы ([step]: `feed`, `network`, `servers`), чтобы долгий шаг был
  /// виден («Ждём сеть…»), а не одно «Подключаемся…». Незнакомый шаг (новая служба) — «Подключаемся…».
  static String _stateText(AppLocalizations l, VpnStateKind s, String? step) =>
      switch (s) {
        VpnStateKind.disconnected => l.vpnStateDisconnected,
        VpnStateKind.connecting => switch (step) {
          'feed' => l.vpnStateConnectingFeed,
          'network' => l.vpnStateConnectingNetwork,
          'servers' => l.vpnStateConnectingServers,
          _ => l.vpnStateConnecting,
        },
        VpnStateKind.probing => l.vpnStateProbing,
        VpnStateKind.connected => l.vpnStateConnected,
        VpnStateKind.checking => l.vpnStateChecking,
        VpnStateKind.selecting => l.vpnStateSelecting,
        VpnStateKind.reconnecting => l.vpnStateReconnecting,
        VpnStateKind.disconnecting => l.vpnStateDisconnecting,
        VpnStateKind.failed => l.vpnStateFailed,
      };

  /// Подпись кнопки ручного действия; none — кнопки нет. «Обновить приложение» и «Поддержка» пока ведут к повтору
  /// подключения: загрузка обновления — Ф1-11, контакт поддержки — экран «Поддержка».
  static String? _actionText(AppLocalizations l, ManualAction a) => switch (a) {
    ManualAction.none => null,
    ManualAction.retry => l.actionRetry,
    ManualAction.grantPermission => l.actionGrantPermission,
    ManualAction.updateApp => l.actionUpdateApp,
    ManualAction.contactSupport => l.actionContactSupport,
    // Свои кнопки — выше (протокол и место «Авто»).
    ManualAction.pickProtocol || ManualAction.pickPlaceAuto => null,
  };
}

/// Место текущего входа на главном экране: «🇫🇮 Финляндия · Хельсинки», несколько нод в городе — с номером, как в
/// подписи ноды в ленте («Хельсинки 2»). Источник — тот же, что у постоянного уведомления: текущий вход службы
/// ([VpnVariant]: нода, страна, город) и нода ленты с тем же именем (`city`, `city_local`, `label`); страна — названием
/// на языке интерфейса ([countryName], мост `countryNames`). Адресов серверов здесь нет.
///
/// Запасные пути (каждый — с заметкой [note] для журнала): ноды нет в ленте интерфейса (служба подключилась по своей
/// сохранённой) — город из входа службы через [cityName] (`GET /v1/servers`, иначе по-английски), без номера; у ноды
/// нет города — только флаг и страна; нет и страны — строки нет ([line] null).
({String? line, String? note}) connectedPlace(
  VpnVariant now,
  NativeConfig? feed, {
  required String Function(String code) countryName,
  required String Function(String country, String city) cityName,
  required String lang,
}) {
  NativeNode? node;
  for (final n in feed?.nodes ?? const <NativeNode>[]) {
    if (n.name == now.node) {
      node = n;
      break;
    }
  }
  final country = now.country.isNotEmpty ? now.country : (node?.country ?? '');
  if (country.isEmpty) {
    return (line: null, note: 'no country for node ${now.node}: no place line');
  }
  final flag = flagOf(country);
  final head = flag.isEmpty
      ? countryName(country)
      : '$flag ${countryName(country)}';
  String? note;
  String city;
  if (node != null) {
    final local = node.cityLocal[lang];
    city = local != null && local.isNotEmpty ? local : node.city;
    if (city.isNotEmpty) city += _nodeNumber(node);
  } else {
    city = now.city.isEmpty ? '' : cityName(country, now.city);
    note =
        'node ${now.node} is not in the app feed: the place is from the vpn service, without a number';
  }
  if (city.isEmpty) {
    return (
      line: head,
      note: note ?? 'no city for node ${now.node}: only the country is shown',
    );
  }
  return (line: '$head · $city', note: note);
}

/// Номер ноды в городе из её подписи в ленте («🇫🇮 Хельсинки 2» → « 2»; панель нумерует, если в городе несколько нод,
/// VPN-system `subscription.Labels`). Название города, само кончающееся цифрой, номером не считается.
String _nodeNumber(NativeNode node) {
  final m = RegExp(r' (\d+)$').firstMatch(node.label);
  if (m == null) return '';
  final digitEnd = RegExp(r'\d$');
  if (digitEnd.hasMatch(node.city) ||
      node.cityLocal.values.any(digitEnd.hasMatch)) {
    return '';
  }
  return ' ${m.group(1)}';
}

/// Подпись протокола на главном экране: «Протокол: Авто · сейчас X», «Протокол: Авто» (ещё не подключено) или
/// «Протокол: X · выбран вручную» — закреплённый протокол не похож на «Авто».
String protocolLabel(
  AppLocalizations l,
  String protocol,
  String? nowLabel,
  String Function(String value) title,
) {
  if (protocol != protocolAuto) return l.homeProtocolManual(title(protocol));
  if (nowLabel != null) return l.homeProtocolAutoNow(nowLabel);
  return l.homeProtocol(l.protocolAuto);
}

/// Строка под кнопкой, когда через VPN идут не все приложения (полевой отчёт 0.1.3: «Подключено» при «Только выбранные»
/// принимали за «всё через VPN»): «Через VPN только N приложений» или «N приложений мимо VPN». По ленте службы
/// (`settings.routing.apps` — то, что применяет туннель); ленты или настроек нет, все приложения — null (строки нет).
String? appsLine(AppLocalizations l, NativeConfig? feed) {
  final r = feed?.settings?.routing;
  if (r == null) return null;
  return switch (r.appsMode) {
    'only' => l.homeAppsOnly(r.apps.length),
    'bypass' when r.apps.isNotEmpty => l.homeAppsBypass(r.apps.length),
    _ => null,
  };
}

/// Строка блокировки приложений, пока VPN не подключён (служба, AppBlock.kt): «Tayra блокирует N приложений», «Kill
/// switch: …» или почему блокировка не действует (код — docs/05-errors.md). Второе значение — это отказ (цвет ошибки).
/// VPN подключается или подключён — null: блокируемых тогда отклоняет туннель.
(String, bool)? blockingLine(AppLocalizations l, VpnStatus status) {
  // Windows: kill switch службы держит без туннеля (VPN упал после подключения или служба перезапустилась) — интернет
  // закрыт до подключения или «Отключить» (docs/08, «Kill switch»); с включения компьютера — своя строка: служба
  // пробует снова (docs/08, «Подключение при включении компьютера»). На Android такой причины удержания нет.
  if (status.hold?.reason == killSwitchBootHoldReason) {
    return (l.homeKillSwitchBootHolding, true);
  }
  if (status.hold?.reason == killSwitchHoldReason) {
    return (l.homeKillSwitchHolding, true);
  }
  final b = status.blocking;
  final idle =
      status.state == VpnStateKind.disconnected ||
      status.state == VpnStateKind.failed;
  if (b == null || !idle) return null;
  if (b.problem case final code?) {
    return (
      switch (code) {
        'block_vpn_permission' => l.homeBlockingPermission,
        // «Блокировать интернет без VPN» при другом VPN не действует — сказать прямо, а не общими словами.
        'block_vpn_revoked' =>
          b.killSwitch
              ? l.homeBlockingRevokedKillSwitch
              : l.homeBlockingRevoked,
        _ => l.homeBlockingFailed(code),
      },
      true,
    );
  }
  if (!b.active) return null;
  return (b.allExcept ? l.homeBlockingAll : l.homeBlockingApps(b.apps), false);
}

/// «VPN передан другому приложению» (служба: onRevoke, AutoStart.kt): только пока VPN не подключён и не на паузе —
/// «Подключить» снимает передачу.
bool handedOverShown(VpnStatus status) =>
    status.handedOver &&
    status.state == VpnStateKind.disconnected &&
    status.hold?.reason != 'pause';

/// Время подключения «чч:мм:сс» под кнопкой. Обновляется раз в секунду само: главный экран при этом не перестраивается
/// (раньше таймер экрана перестраивал весь список плашек и кнопок каждую секунду, docs/07, «Зависания интерфейса»).
class ElapsedTime extends StatefulWidget {
  const ElapsedTime({super.key, required this.sinceMillis});

  /// Начало подключения (VpnStatus.connectedSinceMillis), миллисекунды эпохи.
  final int sinceMillis;

  static String format(Duration d) {
    String two(int v) => v.toString().padLeft(2, '0');
    final h = d.inHours, m = d.inMinutes % 60, sec = d.inSeconds % 60;
    return '${two(h)}:${two(m)}:${two(sec)}';
  }

  @override
  State<ElapsedTime> createState() => _ElapsedTimeState();
}

class _ElapsedTimeState extends State<ElapsedTime> {
  late final Timer _tick;

  @override
  void initState() {
    super.initState();
    _tick = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _tick.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final d = DateTime.now().difference(
      DateTime.fromMillisecondsSinceEpoch(widget.sinceMillis),
    );
    return Text(
      ElapsedTime.format(d),
      key: const Key('vpn-time'),
      textAlign: TextAlign.center,
      style: Theme.of(context).textTheme.titleMedium,
    );
  }
}
