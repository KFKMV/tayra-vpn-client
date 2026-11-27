import 'dart:async';

import 'package:flutter/material.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../widgets/common.dart';

/// Список мест (VPN-system docs/19, «Главный экран»; docs/04 `GET /v1/servers`): «Авто», затем страны с городами в
/// порядке ответа (порядок ленты того же запроса). У города — название на языке пользователя (`city_local`) и
/// «Перегружен» (`busy` — выбрать нельзя); скорость сервера (`speed`) не показывается. Серые страны (`paid_only`) — «в
/// платной версии». Выбор места — функция платной подписки: в пробной доступно только «Авто». Сколько нод в городе,
/// не показывается. Задержка до места появится вместе с замерами VPN-службы (Ф1-4).
class PlacesScreen extends StatefulWidget {
  const PlacesScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<PlacesScreen> createState() => _PlacesScreenState();
}

class _PlacesScreenState extends State<PlacesScreen> {
  var _busy = false;
  String? _error;

  AppServices get s => widget.services;
  AccountController get a => s.account;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_load()));
  }

  Future<void> _load() async {
    final l = AppLocalizations.of(context);
    try {
      await a.loadServers(lang: l.localeName);
      if (mounted) setState(() => _error = null);
    } on SessionLost {
      return;
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = actionErrorText(l, e));
    }
  }

  Future<void> _choose({String? country, String? city}) async {
    final l = AppLocalizations.of(context);
    final nav = Navigator.of(context);
    setState(() => _busy = true);
    var done = false;
    String? resetFrom;
    await runAction(context, () async {
      resetFrom = await a.changePlace(country: country, city: city);
      done = true;
    });
    if (!mounted) return;
    setState(() => _busy = false);
    if (!done) return;
    final place = country == null
        ? l.placeAuto
        : a.placeName(country, city, l.localeName);
    s.showMessage(
      resetFrom == null
          ? l.placesChanged(place)
          : l.homePlaceProtocolReset(a.protocolTitle(resetFrom!), place),
    );
    // Лента с новым местом: не пришла — прежняя остаётся, причина — в журнале.
    unawaited(
      a.refreshFeed().catchError(
        (Object e) =>
            s.log.warn('feed refresh after the place change failed: $e'),
      ),
    );
    nav.pop();
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.placesTitle)),
      body: ListenableBuilder(
        listenable: a,
        builder: (context, _) {
          final servers = a.servers;
          final exit = a.deviceInfo?.exit;
          final canChoose = servers?.canChooseServer ?? false;
          return RefreshIndicator(
            onRefresh: _load,
            child: ListView(
              padding: screenPadding(context),
              children: [
                ListTile(
                  key: const Key('place-auto'),
                  enabled: !_busy,
                  selected: exit == null,
                  leading: const Icon(Icons.bolt_outlined),
                  title: Text(l.placeAuto),
                  subtitle: Text(l.placesAutoHint),
                  trailing: exit == null ? const Icon(Icons.check) : null,
                  onTap: exit == null || !canChoose ? null : () => _choose(),
                ),
                const Divider(),
                if (_error != null)
                  Padding(
                    padding: const EdgeInsets.all(16),
                    child: ErrorText(_error!),
                  ),
                if (servers == null && _error == null)
                  Padding(
                    padding: const EdgeInsets.all(16),
                    child: Text(l.placesListPending),
                  ),
                if (servers != null && !canChoose)
                  Padding(
                    padding: const EdgeInsets.all(16),
                    child: Text(
                      l.placesTrialOnlyAuto,
                      key: const Key('trial-only-auto'),
                    ),
                  ),
                for (final c in servers?.countries ?? const <ServerCountry>[])
                  ..._country(context, l, c, exit, canChoose),
              ],
            ),
          );
        },
      ),
    );
  }

  List<Widget> _country(
    BuildContext context,
    AppLocalizations l,
    ServerCountry c,
    ExitPlace? exit,
    bool canChoose,
  ) {
    final name = '${flagOf(c.country)} ${a.countryName(c.country)}'.trim();
    final grey = Theme.of(context).disabledColor;
    if (!c.available) {
      return [
        ListTile(
          key: Key('country-${c.country}'),
          enabled: false,
          title: Text(name, style: TextStyle(color: grey)),
          subtitle: Text(
            c.locked == ServerCountry.lockedPaidOnly
                ? l.placesPaidOnly
                : l.placesUnavailable,
          ),
        ),
      ];
    }
    final wholeSelected =
        exit != null && exit.country == c.country && (exit.city ?? '').isEmpty;
    return [
      ListTile(
        key: Key('country-${c.country}'),
        enabled: canChoose && !_busy,
        title: Text(name),
        subtitle: Text(l.placesWholeCountry),
        selected: wholeSelected,
        trailing: wholeSelected ? const Icon(Icons.check) : null,
        onTap: wholeSelected ? null : () => _choose(country: c.country),
      ),
      for (final city in c.cities)
        if (city.city.isNotEmpty)
          ListTile(
            key: Key('city-${c.country}-${city.city}'),
            enabled: canChoose && !_busy && !city.busy,
            contentPadding: const EdgeInsets.only(left: 40, right: 16),
            title: Text(city.cityFor(l.localeName)),
            // Скорость сервера (`speed`) пользователю не показывается (решение владельца 25.11.2026): она — для
            // админки; под городом — только «Перегружен».
            subtitle: city.busy ? Text(l.placesBusy) : null,
            selected: exit?.country == c.country && exit?.city == city.city,
            trailing: exit?.country == c.country && exit?.city == city.city
                ? const Icon(Icons.check)
                : null,
            onTap: () => _choose(country: c.country, city: city.city),
          ),
    ];
  }
}
