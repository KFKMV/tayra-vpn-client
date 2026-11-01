import '../../l10n/app_localizations.dart';
import 'vpn_controller.dart';

/// Строка «VPN-движки: …» раздела «О приложении» — движки и версии, как служба пишет их в журнал при запуске
/// (`vpn service created: ... engines=[...]`): «sing-box 1.14.3, Xray 1.260327.0, AmneziaWG 3.1.20260828». Движок,
/// не встроенный в сборку, — с пометкой «не встроен». Пустой список (ядро без адаптеров) — текст «не загрузились»:
/// показывать нечего, а это сбой сборки.
String enginesText(AppLocalizations l, List<VpnEngine> engines) {
  if (engines.isEmpty) return l.settingsEnginesCoreFailed;
  return l.settingsEngines(
    engines
        .map((e) {
          final t = '${engineLabel(e.name)} ${engineVersion(e.version)}';
          return e.built ? t : l.settingsEngineNotBuilt(t);
        })
        .join(', '),
  );
}

/// Имя движка так, как его пишут сами проекты; незнакомое (адаптер новее этой версии интерфейса) — как прислала служба.
String engineLabel(String name) => switch (name) {
  'sing-box' => 'sing-box',
  'xray' => 'Xray',
  'amneziawg' => 'AmneziaWG',
  _ => name,
};

/// Версия без «v» тега Go-модуля: `v1.14.3` → `1.14.3`.
String engineVersion(String version) =>
    version.startsWith('v') ? version.substring(1) : version;
