import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../settings/local_settings.dart';
import '../theme/tayra_theme.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import '../widgets/unsaved_changes.dart';
import 'app_picker_screen.dart';

/// Режим маршрутизации — переключатель со своим списком (VPN-system docs/04, «Маршрутизация — переключатели со своими
/// списками», миграция 00095): ключ переключателя → ключ списка. В описании настроек панели (`GET /v1/settings`) этой
/// связи нет — она здесь, по правилам панели (internal/devices/settings.go). Список показывается строкой «N записей ›»
/// под переключателем — и при выключенном режиме: его можно посмотреть и подготовить заранее (панель его хранит и не
/// стирает), действует он только при включённом.
const switchLists = {
  'vpn_routes_on': 'vpn_routes',
  'direct_routes_on': 'direct_routes',
  'vpn_apps_on': 'vpn_apps',
  'direct_apps_on': 'direct_apps',
  'blocked_apps_on': 'blocked_apps',
};

/// Переключатели, которым нужен непустой список (VPN-system docs/04, «Переключатель и его непустой список»; у панели —
/// `needs_items`): опустел список — панель выключает переключатель сама и называет его в `switched_off` (экран
/// показывает «Также выключено: …»); явно включить с пустым списком нельзя (400 `settings_conflict`). Пустой список
/// сохранить можно — редактор только предупреждает подсказкой «Если список будет пустым, «…» выключится». С полевого
/// отчёта 0.1.7 — все пять режимов: «Мимо VPN — 0 записей» при включённом «Сайты мимо VPN» вводило в заблуждение.
const switchNeedsEntries = {
  'vpn_routes_on',
  'direct_routes_on',
  'vpn_apps_on',
  'direct_apps_on',
  'blocked_apps_on',
};

/// Сеть записи списка сайтов («192.0.2.0/24», «8.8.8.8», «2001:db8::/32»): байты адреса и длина префикса; сайт по имени
/// — null.
({List<int> bytes, int bits})? _routeNet(String entry) {
  final i = entry.indexOf('/');
  final addr = InternetAddress.tryParse(i < 0 ? entry : entry.substring(0, i));
  if (addr == null) return null;
  final raw = addr.rawAddress;
  final bits = i < 0 ? raw.length * 8 : int.tryParse(entry.substring(i + 1));
  if (bits == null || bits < 0 || bits > raw.length * 8) return null;
  return (bytes: raw, bits: bits);
}

/// [outer] целиком содержит [inner] (то же семейство адресов, префикс не длиннее, общие биты совпадают).
bool _netContains(
  ({List<int> bytes, int bits}) outer,
  ({List<int> bytes, int bits}) inner,
) {
  if (outer.bytes.length != inner.bytes.length || outer.bits > inner.bits) {
    return false;
  }
  for (var b = 0; b < outer.bits; b++) {
    final mask = 0x80 >> (b % 8);
    if (outer.bytes[b ~/ 8] & mask != inner.bytes[b ~/ 8] & mask) return false;
  }
  return true;
}

/// Запись «Мимо VPN», которая при «Только выбранные сайты через VPN» ничего не меняет — и так идёт напрямую (VPN-system
/// docs/04, «Как решается, куда идёт соединение»: точнее — сильнее, остальное — напрямую по режиму). Действует только
/// запись точнее «Через VPN»: поддомен его сайта или сеть внутри его сети. Сайт, когда в «Через VPN» есть сети, не
/// отмечается: его адрес может оказаться в такой сети, и тогда запись действует (адрес сайта приложение не знает).
/// Запись — как её ввели или как её сохранила панель: «*.» и регистр не важны.
bool alreadyDirect(String entry, List<String> vpnRoutes) {
  final e = entry.trim().toLowerCase().replaceFirst(RegExp(r'^\*\.'), '');
  final net = _routeNet(e);
  final vpnNets = [for (final v in vpnRoutes) ?_routeNet(v)];
  if (net != null) return !vpnNets.any((v) => _netContains(v, net));
  if (vpnNets.isNotEmpty) return false;
  return !vpnRoutes.any((v) => e.endsWith('.${v.toLowerCase()}'));
}

/// Разделы экрана (полевой отчёт 0.1.3: «по сайтам» и «по приложениям» путались): ключи по порядку. Настройки панели,
/// которых здесь нет (новые), — в разделе «Другие настройки», так они не теряются.
const settingSections = {
  'sites': ['vpn_routes_on', 'direct_routes_on', 'lan_bypass'],
  'apps': [
    'vpn_apps_on',
    'direct_apps_on',
    hiddenAppsKey,
    'blocked_apps_on',
    'app_kill_switch',
  ],
};

/// Локальная настройка «Показывать уведомление о блокировке» (local_settings.dart, docs/07, «Блокировка приложений»):
/// на этом экране — под разделом «Приложения», рядом с «Без интернета»; сохраняется на устройстве и сразу уходит службе.
const blockNoticeKey = 'vpn_block_notice';

/// Вид записи списка «приложение» (`items` у `GET /v1/settings`; VPN-system devices.ItemApp).
const itemApp = 'app';

/// «Скрыть VPN от приложений» (VPN-system docs/04, «Приложения мимо VPN: напрямую через Tayra или скрыть VPN»): список
/// панели без своего переключателя — отдельный пункт раздела «Приложения», виден всегда (полевой отчёт 28.10.2026:
/// переключатель в выборе приложений «Мимо VPN» не нашли). Выбор — тем же экраном, что у других списков приложений.
/// Действует при любом режиме: при «все через VPN» и «Только выбранные через VPN» скрыть можно любое приложение (из
/// «через VPN» и «Без интернета» панель его сама уберёт и назовёт — `disjoint`, «Убрано из списка …»); при «Выбранные
/// приложения мимо VPN» — только из «Приложения мимо VPN» (`within`): выбор показывает только их и поясняет почему
/// ([hiddenWithinKeys]). По умолчанию пуст: приложения мимо VPN идут напрямую через Tayra.
const hiddenAppsKey = 'hidden_apps';

/// Правило панели `within` для [hiddenAppsKey] (VPN-system devices.SettingSpecs): пока включён переключатель, скрыть
/// можно только приложения его списка.
const hiddenWithinKeys = (on: 'direct_apps_on', list: 'direct_apps');

/// Настройки этого устройства на панели (VPN-system docs/04, «Настройки устройства»): экран строится по
/// `GET /v1/settings?lang=` — названия, описания и варианты на языке интерфейса, только настройки для `app`; разделы
/// «Сайты и адреса», «Приложения» и «Другие настройки». Изменение — `PATCH /v1/devices/{id}/settings`: что выключилось
/// само (`switched_off`) и что ушло из другого списка (`removed`) — сообщением; несовместимое сочетание панель не
/// сохраняет (400 — текст по коду). Значения по умолчанию записаны панелью при создании устройства: здесь ничего не
/// подставляется. После сохранения служба VPN перечитывает ленту и применяет настройки сама; итог — сообщением
/// («Настройки применены»). Пока служба применяет их к подключённому VPN или меняет туннель (`reconnecting`), переключатели
/// недоступны и под заголовком идёт полоса хода ([settingsApplyWait]); время запроса, ленты и применения — в журнале.
class DeviceSettingsScreen extends StatefulWidget {
  const DeviceSettingsScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<DeviceSettingsScreen> createState() => _DeviceSettingsScreenState();
}

/// Сколько экран держит переключатели недоступными после сохранения, пока служба применяет настройки к подключённому VPN
/// (итог `settings_apply`): лента — до 20 с (FeedTimeout службы), туннель на новой ленте и замер — секунды, 60 с — с
/// запасом. Итога нет за это время — переключатели снова доступны, строка журнала; итог, если придёт позже, всё равно
/// показывается (docs/07, «Настройки устройства: применение»).
const settingsApplyWait = Duration(seconds: 60);

class _DeviceSettingsScreenState extends State<DeviceSettingsScreen> {
  String? _error;

  /// Идёт запрос PATCH.
  var _busy = false;

  /// Служба применяет сохранённые настройки к подключённому VPN: переключатели недоступны до итога (или
  /// [settingsApplyWait]).
  var _applying = false;
  Timer? _applyTimer;
  late final StreamSubscription<SettingsChange> _localSub;

  /// После сохранения — ждём итог применения службой новее этого времени (VpnStatus.settingsApply.atMillis); null —
  /// не ждём.
  int? _waitApplySince;

  /// Время последнего сохранения: от него — время до итога в журнале ([_onVpn]).
  final _sinceSave = Stopwatch();

  /// Служба меняет туннель (`reconnecting`: применение настроек, переподключение). Запрос, начатый в это время, ждал бы
  /// DNS Windows ~12 с: имя панели спрашивается, пока kill switch держит без туннеля, и служба DNS Windows отвечает
  /// только после своих повторов (системный тест TAYRA_SYS_APPLY, `during-swap+…-name`; полевой отчёт 05.11.2026 —
  /// переключатель недоступен ~10 с). Поэтому сохранять в это время нельзя.
  var _tunnelChanging = false;

  /// Переключатели и списки недоступны: идёт сохранение, служба применяет настройки или меняет туннель.
  bool get _locked => _busy || _applying || _tunnelChanging;

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    _tunnelChanging = s.vpn.value.state == VpnStateKind.reconnecting;
    s.vpn.addListener(_onVpn);
    _localSub = s.settings.changes.where((c) => c.key == blockNoticeKey).listen(
      (_) {
        if (mounted) setState(() {});
      },
    );
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  @override
  void dispose() {
    _applyTimer?.cancel();
    s.vpn.removeListener(_onVpn);
    unawaited(_localSub.cancel());
    super.dispose();
  }

  Future<void> _load() async {
    final l = AppLocalizations.of(context);
    try {
      await a.loadSpecs(lang: l.localeName);
      if (a.deviceInfo == null) await a.refreshDevice();
      if (mounted) setState(() => _error = null);
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
  }

  String _title(String key) => a.settingTitle(key) ?? key;

  /// Спецификация настройки для этого устройства; нет (панель старше приложения) — null.
  SettingSpec? _spec(String key) =>
      a.specs?.forType(Device.typeApp).where((x) => x.key == key).firstOrNull;

  /// Сохраняет [values] одним PATCH; ошибка — текстом по коду, настройки в нём названы своими заголовками; true —
  /// сохранено. После сохранения служба VPN перечитывает ленту ([_applyToVpn]).
  Future<bool> _save(Map<String, Object?> values) async {
    final l = AppLocalizations.of(context);
    setState(() => _busy = true);
    final sw = Stopwatch()..start();
    final ch = await runAction(
      context,
      () => a.updateSettings(values),
      settingTitle: a.settingTitle,
    );
    s.log.info(
      'device settings: PATCH ${ch == null ? 'failed' : 'answered'} in ${sw.elapsedMilliseconds} ms '
      '(${values.keys.join(', ')})',
    );
    if (!mounted) return ch != null;
    setState(() => _busy = false);
    if (ch == null) return false;
    final notes = [
      if (ch.switchedOff.isNotEmpty)
        l.settingsAlsoSwitchedOff(ch.switchedOff.map(_title).join(', ')),
      for (final MapEntry(:key, :value) in ch.removed.entries)
        if (value.isNotEmpty)
          l.deviceSettingsRemoved(_title(key), value.join(', ')),
    ];
    if (notes.isNotEmpty) s.showMessage(notes.join('\n'));
    unawaited(_applyToVpn());
    return true;
  }

  /// Новые настройки — службе VPN: она перечитывает ленту и, если VPN подключён, перестраивает туннель без закрытия
  /// TUN (TayraVpnService, «Настройки применены»). Итог показывает [_onVpn] по `settingsApply` службы; VPN не
  /// подключён — сообщение «применятся при следующем подключении». Отказ запроса ленты — строка в журнале: служба
  /// перечитает ленту сама при следующем опросе или подключении.
  ///
  /// Пока служба применяет настройки к подключённому VPN, переключатели недоступны ([_applying]): до итога `applied` или
  /// `failed`, отключения VPN, ответа «лента та же» (применять нечего), отказа запроса ленты или [settingsApplyWait].
  Future<void> _applyToVpn() async {
    final st = s.vpn.value.state;
    final on = st != VpnStateKind.disconnected && st != VpnStateKind.failed;
    _sinceSave
      ..reset()
      ..start();
    if (!on) {
      _waitApplySince = null;
      if (mounted) {
        s.showMessage(AppLocalizations.of(context).deviceSettingsSavedOffline);
      }
    } else {
      _waitApplySince = s.vpn.value.settingsApply?.atMillis ?? 0;
      _setApplying(true);
      _applyTimer?.cancel();
      _applyTimer = Timer(settingsApplyWait, () {
        if (!_applying) return;
        s.log.warn(
          'device settings: no apply result from the vpn service in ${settingsApplyWait.inSeconds} s after saving '
          '(state ${s.vpn.value.state.name}): the switches are available again, a later result is still shown',
        );
        _setApplying(false);
      });
    }
    final before = s.vpn.feed.value;
    final sw = Stopwatch()..start();
    try {
      await a.refreshFeed();
    } on ApiException catch (e) {
      s.log.warn(
        'feed refresh after the device settings change failed in ${sw.elapsedMilliseconds} ms: ${e.code}',
      );
      // Служба перечитает ленту сама при следующем опросе или подключении: ждать итога сейчас нечего.
      _setApplying(false);
      return;
    }
    final after = s.vpn.feed.value;
    final changed =
        after.etag != before.etag || !listEquals(after.body, before.body);
    s.log.info(
      'device settings: the vpn service refreshed the feed in ${sw.elapsedMilliseconds} ms '
      '(${changed ? 'new feed' : 'the same feed: nothing to apply'})',
    );
    if (!changed) _setApplying(false);
  }

  void _setApplying(bool on) {
    if (!on) _applyTimer?.cancel();
    if (_applying == on) return;
    if (mounted) {
      setState(() => _applying = on);
    } else {
      _applying = on;
    }
  }

  /// Итог применения настроек службой (VpnStatus.settingsApply), которого ждёт экран после сохранения.
  void _onVpn() {
    final since = _waitApplySince;
    final status = s.vpn.value;
    final ap = status.settingsApply;
    final changing = status.state == VpnStateKind.reconnecting;
    if (changing != _tunnelChanging && mounted) {
      setState(() => _tunnelChanging = changing);
    }
    // VPN отключили или он ушёл в отказ: применять не к чему (итог failed, если служба его пришлёт, — ниже).
    if (_applying &&
        (status.state == VpnStateKind.disconnected ||
            status.state == VpnStateKind.failed)) {
      s.log.info(
        'device settings: the vpn is ${status.state.name} while applying: the switches are available again',
      );
      _setApplying(false);
    }
    if (since == null || ap == null || ap.atMillis <= since || !mounted) {
      return;
    }
    final l = AppLocalizations.of(context);
    s.log.info(
      'device settings: the vpn service reported ${ap.result}${ap.code == null ? '' : ' (${ap.code})'} '
      '${_sinceSave.elapsedMilliseconds} ms after saving',
    );
    switch (ap.result) {
      case 'applied':
        _waitApplySince = null;
        _setApplying(false);
        s.showMessage(l.deviceSettingsApplied);
      case 'pending':
        // Ждём ещё: служба применит ленту, когда закончит проверку, и сообщит итог.
        _waitApplySince = ap.atMillis;
        s.showMessage(l.deviceSettingsAppliedLater);
      case 'failed':
        _waitApplySince = null;
        _setApplying(false);
        s.showMessage(l.deviceSettingsApplyFailed(ap.code ?? 'internal'));
      default:
        _waitApplySince = null;
        _setApplying(false);
        s.log.warn(
          'settings apply result ${ap.result} from the vpn service is unknown: not shown',
        );
    }
  }

  Future<void> _chooseEnum(SettingSpec spec, String current) async {
    final picked = await showDialog<String>(
      context: context,
      builder: (c) => SimpleDialog(
        title: Text(spec.title),
        children: [
          for (final v in spec.values)
            ListTile(
              key: Key('${spec.key}-$v'),
              title: Text(spec.valueTitle(v)),
              selected: v == current,
              trailing: v == current ? const Icon(Icons.check) : null,
              onTap: () => Navigator.pop(c, v),
            ),
        ],
      ),
    );
    if (picked == null || picked == current || !mounted) return;
    await _save({spec.key: picked});
  }

  /// Переключатель режима со своим списком. Включение при пустом списке — сначала выбор записей, затем переключатель
  /// вместе со списком одним PATCH; отказ от выбора или пустой итог — режим не включается, ничего не отправляется
  /// (сообщение на экране и строка в журнале). Выключение — только переключатель: список хранится.
  Future<void> _toggleMode(SettingSpec spec, bool on) async {
    final listKey = switchLists[spec.key]!;
    final listSpec = _spec(listKey);
    final list = a.deviceInfo?.settings[listKey];
    if (!on || listSpec == null || list is! List || list.isNotEmpty) {
      if (on && (listSpec == null || list is! List)) {
        // Списка нет у этого устройства или значение не списком (панель новее приложения): переключатель — один,
        // ответ панели скажет, если так нельзя.
        s.log.warn(
          'device setting ${spec.key}: list $listKey is not available, saving the switch alone',
        );
      }
      await _save({spec.key: on});
      return;
    }
    // Пустой итог включения не отправляется: режим без записей панель не включает (а «Мимо VPN» без записей ничего бы
    // не менял) — редактор закрывается, как при отказе от выбора.
    var chosen = true;
    final saved = await _openList(
      listSpec,
      const [],
      save: (edited) async {
        if (edited.isEmpty) {
          chosen = false;
          return true;
        }
        return _save({spec.key: true, listKey: edited});
      },
    );
    if (!mounted || (saved && chosen)) return;
    s.log.info(
      'device setting ${spec.key} stays off: nothing chosen in $listKey',
    );
    s.showMessage(
      AppLocalizations.of(context).deviceSettingsSwitchKept(spec.title),
    );
  }

  /// Редактор списка: приложения (`items` с видом [itemApp]) — выбор установленных, остальное — ввод записей. [save]
  /// сохраняет итог (PATCH), true — сохранено. Оба редактора зовут его сами и при отказе остаются открытыми — введённое
  /// не теряется; «Назад» с несохранённым спрашивает «Сохранить изменения?» (UnsavedChangesGuard). [emptySwitchesOff] —
  /// название включённого переключателя, который выключится, если список сохранят пустым: подсказка, сохранению она
  /// не мешает. [alreadyDirectOf] — список «Через VPN» включённого режима: записи «Мимо VPN», которые и так идут
  /// напрямую ([alreadyDirect]), отмечаются. [choices] и [choicesHint] — у выбора приложений (AppPickerScreen): из
  /// каких можно выбирать и почему. Результат — сохранено ли.
  Future<bool> _openList(
    SettingSpec spec,
    List<String> current, {
    String? emptySwitchesOff,
    List<String>? alreadyDirectOf,
    List<String>? choices,
    String? choicesHint,
    required Future<bool> Function(List<String>) save,
  }) async {
    final nav = Navigator.of(context);
    final apps = _appsList(spec);
    final saved = await nav.push<bool>(
      MaterialPageRoute(
        builder: (_) => apps
            ? AppPickerScreen(
                services: s,
                spec: spec,
                selected: current,
                emptySwitchesOff: emptySwitchesOff,
                choices: choices,
                choicesHint: choicesHint,
                save: save,
              )
            : _ListEditor(
                spec: spec,
                items: current,
                emptySwitchesOff: emptySwitchesOff,
                alreadyDirectOf: alreadyDirectOf,
                save: save,
              ),
      ),
    );
    return saved ?? false;
  }

  Future<void> _editList(
    SettingSpec spec,
    List<String> current,
    Map<String, Object?> values,
  ) async {
    // Включённый переключатель, которому этот список нужен непустым: пустой список сохранить можно — панель выключит
    // переключатель сама (switched_off, «Также выключено: …»); редактор заранее говорит об этом подсказкой.
    String? emptySwitchesOff;
    for (final MapEntry(key: on, value: list) in switchLists.entries) {
      if (list == spec.key &&
          switchNeedsEntries.contains(on) &&
          values[on] == true) {
        emptySwitchesOff = _title(on);
      }
    }
    // «Мимо VPN» при «Только выбранные сайты через VPN»: записи, которые и так идут напрямую, отмечаются в редакторе.
    final vpnRoutes = values['vpn_routes'];
    final direct =
        spec.key == 'direct_routes' &&
            values['vpn_routes_on'] == true &&
            vpnRoutes is List
        ? [for (final x in vpnRoutes) '$x']
        : null;
    // «Скрыть VPN от приложений» при «Выбранные приложения мимо VPN»: только из «Приложения мимо VPN» (within панели).
    final within = values[hiddenWithinKeys.list];
    final onlyDirect =
        spec.key == hiddenAppsKey &&
            values[hiddenWithinKeys.on] == true &&
            within is List
        ? [for (final x in within) '$x']
        : null;
    await _openList(
      spec,
      current,
      emptySwitchesOff: emptySwitchesOff,
      alreadyDirectOf: direct,
      choices: onlyDirect,
      choicesHint: onlyDirect == null
          ? null
          : AppLocalizations.of(context).deviceSettingsHiddenOnlyDirect(
              _title(hiddenWithinKeys.on),
              _title(hiddenWithinKeys.list),
            ),
      save: (edited) => _save({spec.key: edited}),
    );
  }

  /// Список приложений (`items` с видом [itemApp]): выбор установленных, а не ввод записей.
  bool _appsList(SettingSpec spec) =>
      (spec.items[Device.typeApp] ?? const []).contains(itemApp);

  /// Строка списка под переключателем режима (включённым или выключенным): «N записей ›», по нажатию — редактор.
  Widget _listRow(
    AppLocalizations l,
    SettingSpec spec,
    List<String> items,
    Map<String, Object?> values,
  ) => ListTile(
    key: Key('setting-${spec.key}'),
    enabled: !_locked,
    contentPadding: const EdgeInsets.only(left: 32, right: 16),
    title: Text(spec.title),
    subtitle: Text(l.deviceSettingsItems(items.length)),
    trailing: const Icon(Icons.chevron_right),
    onTap: () => _editList(spec, items, values),
  );

  List<Widget> _tiles(
    AppLocalizations l,
    SettingSpec spec,
    Map<String, Object?> values,
  ) {
    final theme = Theme.of(context);
    final small = theme.textTheme.bodySmall?.copyWith(
      color: theme.colorScheme.onSurfaceVariant,
    );
    final v = values[spec.key];
    final listKey = switchLists[spec.key];
    switch (spec.kind) {
      case SettingSpec.kindBool when v is bool && listKey != null:
        // Режим со своим списком: галочка, под ней — строка списка. Список виден и правится и при выключенном режиме
        // (полевой отчёт 02.11.2026: «Без интернета» без записей нельзя было подготовить заранее): панель хранит его,
        // а действует он только при включённом.
        final listSpec = _spec(listKey);
        final list = values[listKey];
        return [
          CheckboxListTile(
            key: Key('setting-${spec.key}'),
            title: Text(spec.title),
            subtitle: Text(spec.description, style: small),
            value: v,
            onChanged: _locked ? null : (x) => _toggleMode(spec, x ?? false),
          ),
          // «Сайты мимо VPN» вместе с «Только выбранные сайты через VPN»: всё, чего нет в «Через VPN», и так идёт
          // напрямую — действуют только более точные записи (вопрос владельца, 0.1.7).
          if (v &&
              spec.key == 'direct_routes_on' &&
              values['vpn_routes_on'] == true)
            Padding(
              padding: const EdgeInsets.only(left: 32, right: 16, bottom: 4),
              child: Text(
                l.deviceSettingsDirectInsideVpn,
                key: const Key('direct-inside-vpn'),
                style: small,
              ),
            ),
          if (listSpec != null && list is List)
            _listRow(l, listSpec, [for (final x in list) '$x'], values),
        ];
      case SettingSpec.kindBool when v is bool:
        return [
          SwitchListTile(
            key: Key('setting-${spec.key}'),
            title: Text(spec.title),
            subtitle: Text(spec.description, style: small),
            value: v,
            onChanged: _locked ? null : (x) => _save({spec.key: x}),
          ),
        ];
      case SettingSpec.kindEnum when v is String:
        // Заголовок, под ним текущее значение — полем выбора со стрелкой раскрытия, ниже описание мелким шрифтом.
        return [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(spec.title, style: theme.textTheme.titleMedium),
                const SizedBox(height: 8),
                InkWell(
                  key: Key('setting-${spec.key}'),
                  borderRadius: BorderRadius.circular(4),
                  onTap: _locked ? null : () => _chooseEnum(spec, v),
                  child: InputDecorator(
                    decoration: InputDecoration(
                      enabled: !_locked,
                      isDense: true,
                      border: const OutlineInputBorder(),
                      suffixIcon: const Icon(Icons.arrow_drop_down),
                    ),
                    child: Text(
                      spec.valueTitle(v),
                      key: Key('setting-${spec.key}-value'),
                      style: theme.textTheme.bodyLarge,
                    ),
                  ),
                ),
                const SizedBox(height: 6),
                Text(spec.description, style: small),
              ],
            ),
          ),
        ];
      case SettingSpec.kindList when v is List:
        // Список без своего переключателя («Скрыть VPN от приложений» или новая настройка панели): плитка с числом
        // записей (у списка приложений — «N приложений») и описанием.
        final items = [for (final x in v) '$x'];
        return [
          ListTile(
            key: Key('setting-${spec.key}'),
            enabled: !_locked,
            title: Text(spec.title),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  _appsList(spec)
                      ? l.deviceSettingsAppsCount(items.length)
                      : l.deviceSettingsItems(items.length),
                  key: Key('setting-${spec.key}-count'),
                ),
                Text(spec.description, style: small),
              ],
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => _editList(spec, items, values),
          ),
        ];
    }
    // Незнакомый вид или значение не того типа (панель новее приложения): только описание и «в личном кабинете».
    s.log.warn(
      'device setting ${spec.key}: kind ${spec.kind} with ${v.runtimeType} is shown read-only',
    );
    return [
      ListTile(
        key: Key('setting-${spec.key}'),
        title: Text(spec.title),
        subtitle: Text('${spec.description}\n${l.deviceSettingsInCabinet}'),
        isThreeLine: true,
      ),
    ];
  }

  /// Локальная настройка уведомления блокировки — не PATCH панели: значение на устройстве, служба меняет канал сразу.
  Widget _blockNoticeTile(AppLocalizations l) {
    final theme = Theme.of(context);
    return SwitchListTile(
      key: const Key(blockNoticeKey),
      title: Text(l.vpnBlockNotice),
      subtitle: Text(
        l.vpnBlockNoticeDescription,
        style: theme.textTheme.bodySmall?.copyWith(
          color: theme.colorScheme.onSurfaceVariant,
        ),
      ),
      value: s.settings.toggle(blockNoticeKey),
      onChanged: (v) => s.settings.set(blockNoticeKey, '$v'),
    );
  }

  Widget _header(String key, String title, String? hint) {
    final theme = Theme.of(context);
    return Padding(
      key: Key('section-$key'),
      padding: const EdgeInsets.fromLTRB(16, 20, 16, 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: theme.textTheme.titleSmall?.copyWith(
              color: accentText(theme.colorScheme),
            ),
          ),
          if (hint != null) ...[
            const SizedBox(height: 4),
            Text(
              hint,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ],
      ),
    );
  }

  bool _hiddenLogged = false;

  /// Скрытые на этой платформе настройки ([PlatformFeatures.hiddenDeviceSettings]) — одной строкой журнала за экран.
  void _logHidden(Set<String> hidden, List<SettingSpec> all) {
    if (_hiddenLogged || hidden.isEmpty) return;
    _hiddenLogged = true;
    final present = [
      for (final x in all)
        if (hidden.contains(x.key)) x.key,
    ];
    if (present.isEmpty) return;
    s.log.info(
      'device settings: not shown on ${s.platform.features.name}: ${present.join(', ')} (they do not apply here)',
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(l.settingsDeviceSettings),
        // Сохранение или применение службой: полоса хода, переключатели недоступны.
        // Применение службой — ещё и строка «Применяем настройки…»: видно, почему переключатели недоступны.
        bottom: _locked
            ? PreferredSize(
                preferredSize: Size.fromHeight(
                  _applying || _tunnelChanging ? 28 : 4,
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    LinearProgressIndicator(
                      key: Key(
                        _applying || _tunnelChanging
                            ? 'device-settings-applying'
                            : 'device-settings-saving',
                      ),
                    ),
                    if (_applying || _tunnelChanging)
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 4),
                        child: Text(
                          l.deviceSettingsApplying,
                          key: const Key('device-settings-applying-text'),
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ),
                  ],
                ),
              )
            : null,
      ),
      body: ListenableBuilder(
        listenable: a,
        builder: (context, _) {
          final specs = a.specs;
          final values = a.deviceInfo?.settings;
          if (_error != null) {
            return ListView(
              padding: screenPadding(context, const EdgeInsets.all(16)),
              children: [
                ErrorText(_error!),
                OutlinedButton(onPressed: _load, child: Text(l.actionRetry)),
              ],
            );
          }
          if (specs == null || values == null) {
            return const Center(child: CircularProgressIndicator());
          }
          final hidden = s.platform.features.hiddenDeviceSettings;
          final all = [
            for (final x in specs.forType(Device.typeApp))
              if (!hidden.contains(x.key)) x,
          ];
          _logHidden(hidden, specs.forType(Device.typeApp));
          final byKey = {for (final x in all) x.key: x};
          // Списки режимов показываются под своим переключателем, не отдельно.
          final shownElsewhere = {
            ...settingSections.values.expand((x) => x),
            for (final MapEntry(:key, :value) in switchLists.entries)
              if (byKey.containsKey(key)) value,
          };
          final rest = [
            for (final x in all)
              if (!shownElsewhere.contains(x.key)) x,
          ];
          List<Widget> section(String id, String title, String? hint) {
            final present = [
              for (final k in settingSections[id]!)
                if (byKey[k] != null) byKey[k]!,
            ];
            if (present.isEmpty) return const [];
            return [
              _header(id, title, hint),
              for (final x in present) ..._tiles(l, x, values),
            ];
          }

          return ListView(
            padding: screenPadding(context),
            children: [
              UpdateBanner(services: s),
              ...section(
                'sites',
                l.deviceSettingsSectionSites,
                l.deviceSettingsSectionSitesHint,
              ),
              // Правила приложений — пакеты Android (docs/08, «Интерфейс на Windows»).
              if (s.platform.features.perAppRules) ...[
                ...section(
                  'apps',
                  l.deviceSettingsSectionApps,
                  l.deviceSettingsSectionAppsHint,
                ),
                _blockNoticeTile(l),
              ],
              // На Windows раздела «Приложения» нет совсем (решение владельца 03.11.2026: раздел с одним пояснением
              // лишний): VPN — для всего компьютера, правила приложений — пакеты Android.
              if (rest.isNotEmpty) ...[
                _header('more', l.deviceSettingsSectionMore, null),
                for (final x in rest) ..._tiles(l, x, values),
              ],
            ],
          );
        },
      ),
    );
  }
}

/// Список записей настройки (сайты, сети): добавить, удалить, сохранить целиком. Приложения — AppPickerScreen.
///
/// «Сохранить» берёт и то, что введено в поле, но ещё не добавлено «+» (полевой отчёт 0.1.3: введённая запись без «+»
/// пропадала — сохранялся список без неё); несколько записей в поле — через запятую или с новой строки. Сохраняет
/// [save] (PATCH панели): отказ — редактор остаётся открытым с введённым, текст ошибки — внизу экрана. «Назад» с
/// несохранённым (список изменён или в поле что-то введено) — «Сохранить изменения?» (UnsavedChangesGuard).
class _ListEditor extends StatefulWidget {
  const _ListEditor({
    required this.spec,
    required this.items,
    required this.save,
    this.emptySwitchesOff,
    this.alreadyDirectOf,
  });

  final SettingSpec spec;
  final List<String> items;
  final Future<bool> Function(List<String>) save;

  /// Включённый переключатель, который выключится, если список сохранят пустым (как у AppPickerScreen): подсказка под
  /// полем ввода; сохранить пустой список можно. null — подсказки нет.
  final String? emptySwitchesOff;

  /// Список «Через VPN» при «Только выбранные сайты через VPN»: записи, которые и так идут напрямую ([alreadyDirect]),
  /// отмечаются «и так напрямую». null — не отмечаются.
  final List<String>? alreadyDirectOf;

  @override
  State<_ListEditor> createState() => _ListEditorState();
}

class _ListEditorState extends State<_ListEditor> {
  late final List<String> _items = [...widget.items];
  final _input = TextEditingController();
  var _saving = false;

  @override
  void initState() {
    super.initState();
    _input.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  /// Записи из поля ввода: через запятую или по строкам, пробелы по краям убираются. Канонический вид делает панель.
  List<String> _pending() => [
    for (final x in _input.text.split(RegExp(r'[,\n]')))
      if (x.trim().isNotEmpty) x.trim(),
  ];

  void _add() {
    final add = _pending();
    if (add.isEmpty) return;
    setState(() {
      for (final v in add) {
        if (!_items.contains(v)) _items.add(v);
      }
      _input.clear();
    });
  }

  /// Есть несохранённое: список не тот, что открыли, или в поле что-то введено.
  bool get _dirty =>
      _pending().isNotEmpty ||
      _items.length != widget.items.length ||
      [for (var i = 0; i < _items.length; i++) _items[i] != widget.items[i]]
          .any((x) => x);

  Future<void> _submit() async {
    _add();
    setState(() => _saving = true);
    final ok = await widget.save([..._items]);
    if (!mounted) return;
    setState(() => _saving = false);
    if (ok) Navigator.pop(context, true);
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final max = widget.spec.maxItems;
    final full = max != null && _items.length >= max;
    final items = widget.spec.items[Device.typeApp] ?? const [];
    final routes = items.contains('site') || items.contains('network');
    final vpnRoutes = widget.alreadyDirectOf;
    return UnsavedChangesGuard(
      dirty: _dirty,
      busy: _saving,
      onSave: _submit,
      child: Scaffold(
        appBar: AppBar(
          title: Text(widget.spec.title),
          actions: [
            TextButton(
              key: const Key('list-save'),
              onPressed: _saving ? null : _submit,
              child: Text(l.actionSave),
            ),
          ],
        ),
        body: ListView(
          padding: screenPadding(context, const EdgeInsets.all(16)),
          children: [
            Text(widget.spec.description),
            if (vpnRoutes != null)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(
                  l.deviceSettingsDirectInsideVpn,
                  key: const Key('list-direct-inside-vpn'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('list-input'),
                    controller: _input,
                    enabled: !full && !_saving,
                    decoration: InputDecoration(
                      hintText: l.deviceSettingsListHint,
                    ),
                    onSubmitted: (_) => _add(),
                  ),
                ),
                IconButton(
                  key: const Key('list-add'),
                  tooltip: l.actionAdd,
                  icon: const Icon(Icons.add),
                  onPressed: full || _saving ? null : _add,
                ),
              ],
            ),
            if (routes)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(
                  l.deviceSettingsRouteSyntax,
                  key: const Key('list-syntax'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
            if (_saving)
              const Padding(
                padding: EdgeInsets.only(top: 12),
                child: LinearProgressIndicator(),
              ),
            if (widget.emptySwitchesOff case final title?)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(
                  l.deviceSettingsEmptySwitchesOff(title),
                  key: const Key('list-empty-switches-off'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
            if (_items.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 16),
                child: Text(l.deviceSettingsListEmpty),
              ),
            for (final item in _items)
              ListTile(
                title: Text(item),
                subtitle: vpnRoutes != null && alreadyDirect(item, vpnRoutes)
                    ? Text(
                        l.deviceSettingsAlreadyDirect,
                        key: Key('already-direct-$item'),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      )
                    : null,
                trailing: IconButton(
                  tooltip: l.actionRemove,
                  icon: const Icon(Icons.delete_outline),
                  onPressed: _saving
                      ? null
                      : () => setState(() => _items.remove(item)),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
