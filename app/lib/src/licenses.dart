// Лицензии компонентов, которых Flutter сам не знает (docs/04-build-and-release.md, «Лицензии в приложении»): лицензия
// самого приложения (GPL-3.0), модули Go ядра и службы Windows (sing-box, Xray-core, amneziawg-go и их зависимости),
// сам Go и библиотеки Android. Тексты — app/assets/licenses/ (tool/component-licenses.sh из GOMODCACHE по закреплённым
// версиям; совпадение с go.mod сверяет CI). Лицензии пакетов Dart и движка Flutter страница «Лицензии» берёт сама.
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'log.dart';

/// Публичный репозиторий исходников выпусков (GPL-3.0 §6d): выпуск кладёт туда исходники своей версии коммитом с
/// тегом `v<версия>` (tool/source-archive.sh, docs/04-build-and-release.md, «Исходники выпусков»).
const sourceRepository = 'https://github.com/KFKMV/tayra-vpn-client';

/// Исходники версии [version] — тег выпуска в [sourceRepository]: `v<версия>` у Android, `win-v<версия>` у Windows
/// ([windows]; выпуски клиентов публикуются своими тегами — версии и коммиты могут различаться, docs/04, «Исходники
/// выпусков»).
Uri sourceCodeUrl(String version, {bool windows = false}) =>
    Uri.parse('$sourceRepository/tree/${windows ? 'win-v' : 'v'}$version');

/// Текст лицензии самого приложения (GPL-3.0) — тот же файл, что запись «Tayra VPN» в [licensesIndexAsset].
const appLicenseAsset = 'assets/licenses/GPL-3.0.txt';

/// Список записей: какие пакеты под каким текстом (`index.json`).
const licensesIndexAsset = 'assets/licenses/index.json';

var _registered = false;

/// Регистрирует записи [licensesIndexAsset] в [LicenseRegistry] один раз за процесс. Тексты читаются, только когда
/// страницу «Лицензии» открыли. Список или текст не прочитался — строка `error` в журнале, страница показывает
/// остальное: молча запись не пропадает.
void registerComponentLicenses(AppLog log, {AssetBundle? bundle}) {
  if (_registered) return;
  _registered = true;
  final assets = bundle ?? rootBundle;
  LicenseRegistry.addLicense(() => componentLicenses(assets, log));
}

/// Записи лицензий из [assets] (отдельно — для тестов).
Stream<LicenseEntry> componentLicenses(AssetBundle assets, AppLog log) async* {
  final List<({List<String> packages, String file})> entries;
  try {
    final index = jsonDecode(
      await assets.loadString(licensesIndexAsset),
    ) as Map<String, Object?>;
    entries = [
      for (final e
          in (index['entries']! as List<Object?>).cast<Map<String, Object?>>())
        (
          packages: (e['packages']! as List<Object?>).cast<String>().toList(),
          file: e['file']! as String,
        ),
    ];
  } on Object catch (e, st) {
    log.error('licenses: $licensesIndexAsset is not readable', e, st);
    return;
  }
  for (final e in entries) {
    final String text;
    try {
      text = await assets.loadString('assets/licenses/${e.file}');
    } on Object catch (err, st) {
      log.error(
        'licenses: assets/licenses/${e.file} of ${e.packages.join(', ')} is not readable',
        err,
        st,
      );
      continue;
    }
    yield LicenseEntryWithLineBreaks(e.packages, text);
  }
}
