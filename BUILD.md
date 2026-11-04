# Tayra VPN — source code / исходный код

Copyright © 2026 Tayra Digital LLP (ТОО «Tayra Digital»). Licensed under GPL-3.0 (`LICENSE`).

[English](#english) · [Русский](#русский)

## English

This is the source code of the Tayra VPN app for Android and Windows, of the version in `version:` of
`app/pubspec.yaml`. The app is licensed under the GNU General Public License version 3 (GPL-3.0), see `LICENSE`. The
source code of every release is at `https://github.com/KFKMV/tayra-vpn-client`: one commit and one tag `v<version>` per
release.

### Contents

| Path | What |
|---|---|
| `app/` | Flutter app: `lib/` (interface), `android/` (Android project, VPN service in Kotlin), `windows/` (Windows runner), `pigeons/` (bridge definitions), `lib/l10n/` (texts), `assets/licenses/` (license texts of the components), `test/` |
| `core/` | Go core `tayra-core`: config parsing, VPN engine adapters, tunnel; `mobile/` (Android AAR), `cmd/tayra-service/` and `winsvc/` (Windows service), `build-aar.sh`, tests |
| `packages/tayra_api/` | Dart client of the account API |
| `contract/` | Config feed samples (`native-v1/`, test data) and the Windows IPC schema (`ipc/`) |
| `tool/component-licenses.sh` | Regenerates `app/assets/licenses/` from the Go module cache |

### Pinned versions

| Tool | Version from |
|---|---|
| Flutter (with Dart) | `.fvmrc` (also `environment.flutter` in `app/pubspec.yaml`) |
| Go | `toolchain` in `core/go.mod` (the `go` command downloads it by itself with the default `GOTOOLCHAIN=auto`) |
| Android NDK (for the AAR) | `27.2.12479018` (r27c) |
| Java | 17 |
| Android SDK | `compileSdk`/`targetSdk` from Flutter, `minSdk 29` (`app/android/app/build.gradle.kts`) |
| gomobile, gobind | `golang.org/x/mobile` of `core/go.mod` (`core/tools.go`), installed by `core/build-aar.sh` |
| Go and Dart dependencies | `core/go.sum`, `app/pubspec.lock`, `packages/tayra_api/pubspec.lock` |

### Build for Android

```sh
# 1. Go core as an AAR (all three ABIs; build tags are set inside the script)
ANDROID_NDK_HOME=/path/to/ndk/27.2.12479018 core/build-aar.sh "$PWD/app/android/app/libs/tayra-core.aar"

# 2. APK per ABI
cd app
flutter pub get
flutter build apk --release --split-per-abi --target-platform android-arm64,android-arm,android-x64 \
  --dart-define=TAYRA_API_URLS=<account API addresses> \
  --dart-define=RELEASE_LIST_PUBKEYS=<public keys of the version list>
# APKs: app/build/app/outputs/flutter-apk/app-<abi>-release.apk
```

`--dart-define` values are **build parameters, not source code**: the addresses of the account API and the keys that
check the signed version list belong to the service the build talks to. All of them are optional; an unset parameter
uses the default written in the source and the app writes the value it uses to its log at start:

| Parameter | What |
|---|---|
| `TAYRA_API_URL`, `TAYRA_API_URLS` | Account API origin, or a comma-separated list in order of preference (default — `defaultApiUrl` in `app/lib/src/config.dart`) |
| `TAYRA_API_TIMEOUT_SECONDS`, `TAYRA_API_PRIMARY_RETRY_MINUTES`, `TAYRA_API_DIRECT_FALLBACK` | API timeouts and fallbacks (defaults in `app/lib/src/config.dart`) |
| `TAYRA_BOT_USERNAME` | Telegram bot for signing in when the API is not reachable |
| `RELEASE_LIST_PUBKEYS` | Public Ed25519 keys of the version list; empty — the build does not check for updates |
| `RELEASE_MIRROR_URL`, `UPDATE_DOWNLOAD_IDLE_SECONDS` | Update mirror and download stall limit (`app/lib/src/update/update_config.dart`) |

A release build is signed with your own key, passed in the environment variables that
`app/android/app/build.gradle.kts` reads; without them the release build stops with an error that names them, and
`flutter build apk --debug` builds APKs signed with the debug key. A build signed with another key does not update
an installed app signed with a different key: remove that one first.

### Build for Windows

On Windows with Flutter and Go:

```sh
cd app && flutter build windows --release --dart-define=TAYRA_API_URLS=<account API addresses>
cd core && go build -tags with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0 -trimpath \
  -ldflags "-checklinkname=0 -s -w -buildid=" -o ../app/build/windows/x64/runner/Release/tayra-service.exe ./cmd/tayra-service
```

Optional for the service: `-X github.com/kfkmv/android-vpn-client/core/winsvc.StartFeedPubKeys=<public keys>` inside
`-ldflags` — the public Ed25519 keys of the start feed of the bot sign-in package (base64 of 32 bytes, comma-separated).
Without it the service does not take the start feed (`start_feed_off`). Also optional: `…/winsvc.ReleaseListPubKeys=<keys>`
(public Ed25519 keys of the signed version list `windows/versions.json`; without them the service does not check for
updates, `update_off`), `…/winsvc.ReleaseMirrorURL=<https address>` (a copy of the download server for updates) and
`…/winsvc.SigningMode=signed` only for a build whose `Tayra.exe` and `tayra-service.exe` are Authenticode-signed (the
service then requires the same publisher from the interface and from update installers; default `unsigned`).

Installer (Inno Setup 6.4.3, a single `.exe`): after the two builds above, on Windows

```sh
ISCC.exe /DAppVersion=<X.Y.Z> /DAppBuild=<N> /DSourceDir=<…\app\build\windows\x64\runner\Release> \
  /DIconFile=<…\app\windows\runner\resources\app_icon.ico> /DOutputDir=<folder> /DOutputName=tayra-setup-<X.Y.Z>-<N>-unsigned \
  /DSigned=0 app\windows\installer\tayra.iss
```

It installs into `C:\Program Files\Tayra`, registers and starts the service (`tayra-service.exe install`, `start`); the
uninstaller removes the service with its firewall filters, the autostart entries of all users and, if chosen, the data in
`C:\ProgramData\Tayra`. Silent: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`; uninstall `/KEEPDATA` keeps the data.

### Tests

```sh
cd core && go test -tags with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0 -ldflags=-checklinkname=0 \
  -skip TestLiveProfiles ./...
cd packages/tayra_api && dart pub get && dart test
cd app && flutter pub get && flutter test
```

`TestLiveProfiles` passes data through every protocol in a separate network namespace (Linux, `unshare -n`, root).

### Third-party components

| Component | License | Where |
|---|---|---|
| sing-box | GPL-3.0-or-later | `core/go.mod` |
| Xray-core | MPL-2.0 | `core/go.mod` |
| amneziawg-go | MIT | `core/go.mod` |
| Other Go modules, Go itself | GPL-3.0, LGPL-3.0 with the static linking exception, MPL-2.0, Apache-2.0, BSD, MIT, Unlicense — texts in `app/assets/licenses/go/`, list in `app/assets/licenses/index.json` | `core/go.mod`, `core/go.sum` |
| Flutter, Dart and Flutter packages (url_launcher, shared_preferences, flutter_secure_storage, share_plus, http, crypto, cryptography, ffi, intl and their dependencies) | BSD-3-Clause, Apache-2.0, MIT — as each package states | `app/pubspec.yaml`, `app/pubspec.lock` |
| androidx.browser, kotlinx-coroutines-android and other AndroidX/Kotlin libraries | Apache-2.0 | `app/android/app/build.gradle.kts` |
| Inno Setup 6.4.3 — only the Windows installer `tayra-setup-….exe` (its setup engine), not the app | Inno Setup License (permissive, keeps the copyright notice of Jordan Russell) | `app/windows/installer/tayra.iss` |

The app shows all of these licenses in Settings → Licenses.

## Русский

Это исходный код приложения Tayra VPN для Android и Windows той версии, что в `version:` файла `app/pubspec.yaml`.
Лицензия приложения — GNU General Public License версии 3 (GPL-3.0), см. `LICENSE`. Исходный код каждого выпуска — в
`https://github.com/KFKMV/tayra-vpn-client`: на выпуск один коммит и тег `v<версия>`.

### Состав

| Путь | Что |
|---|---|
| `app/` | Приложение Flutter: `lib/` (интерфейс), `android/` (проект Android, служба VPN на Kotlin), `windows/` (запуск на Windows), `pigeons/` (описание моста), `lib/l10n/` (тексты), `assets/licenses/` (тексты лицензий компонентов), `test/` |
| `core/` | Ядро Go `tayra-core`: разбор конфигураций, адаптеры VPN-движков, туннель; `mobile/` (AAR для Android), `cmd/tayra-service/` и `winsvc/` (служба Windows), `build-aar.sh`, тесты |
| `packages/tayra_api/` | Клиент API аккаунта на Dart |
| `contract/` | Образцы ленты конфигураций (`native-v1/`, тестовые данные) и схема канала Windows (`ipc/`) |
| `tool/component-licenses.sh` | Заново собирает `app/assets/licenses/` из кэша модулей Go |

### Закреплённые версии

| Что | Откуда версия |
|---|---|
| Flutter (с Dart) | `.fvmrc` (и `environment.flutter` в `app/pubspec.yaml`) |
| Go | `toolchain` в `core/go.mod` (команда `go` скачивает его сама при `GOTOOLCHAIN=auto` по умолчанию) |
| Android NDK (для AAR) | `27.2.12479018` (r27c) |
| Java | 17 |
| Android SDK | `compileSdk`/`targetSdk` — от Flutter, `minSdk 29` (`app/android/app/build.gradle.kts`) |
| gomobile, gobind | `golang.org/x/mobile` из `core/go.mod` (`core/tools.go`), ставит `core/build-aar.sh` |
| Зависимости Go и Dart | `core/go.sum`, `app/pubspec.lock`, `packages/tayra_api/pubspec.lock` |

### Сборка для Android

```sh
# 1. Ядро Go — AAR (три ABI; теги сборки заданы в самом скрипте)
ANDROID_NDK_HOME=/путь/к/ndk/27.2.12479018 core/build-aar.sh "$PWD/app/android/app/libs/tayra-core.aar"

# 2. APK по ABI
cd app
flutter pub get
flutter build apk --release --split-per-abi --target-platform android-arm64,android-arm,android-x64 \
  --dart-define=TAYRA_API_URLS=<адреса API аккаунта> \
  --dart-define=RELEASE_LIST_PUBKEYS=<открытые ключи списка версий>
# APK: app/build/app/outputs/flutter-apk/app-<abi>-release.apk
```

Значения `--dart-define` — **параметры сборки, а не исходный код**: адреса API аккаунта и ключи, которыми проверяется
подписанный список версий, относятся к сервису, с которым работает сборка. Все они необязательны: не заданный параметр
берёт значение по умолчанию из исходного кода, а приложение пишет используемое значение в журнал при запуске:

| Параметр | Что |
|---|---|
| `TAYRA_API_URL`, `TAYRA_API_URLS` | Адрес API аккаунта или список через запятую по порядку (по умолчанию — `defaultApiUrl` в `app/lib/src/config.dart`) |
| `TAYRA_API_TIMEOUT_SECONDS`, `TAYRA_API_PRIMARY_RETRY_MINUTES`, `TAYRA_API_DIRECT_FALLBACK` | Сроки и запасные пути API (по умолчанию — в `app/lib/src/config.dart`) |
| `TAYRA_BOT_USERNAME` | Telegram-бот для входа, когда API недоступен |
| `RELEASE_LIST_PUBKEYS` | Открытые ключи Ed25519 списка версий; пусто — сборка не проверяет обновления |
| `RELEASE_MIRROR_URL`, `UPDATE_DOWNLOAD_IDLE_SECONDS` | Резервное хранилище обновлений и предел простоя загрузки (`app/lib/src/update/update_config.dart`) |

Сборка выпуска подписывается своим ключом — через переменные окружения, которые читает
`app/android/app/build.gradle.kts`; без них сборка выпуска останавливается с ошибкой, где они названы, а
`flutter build apk --debug` собирает APK с отладочным ключом. Сборка с другим ключом не обновляет установленное
приложение с другой подписью: его сначала удаляют.

### Сборка для Windows

На Windows с Flutter и Go:

```sh
cd app && flutter build windows --release --dart-define=TAYRA_API_URLS=<адреса API аккаунта>
cd core && go build -tags with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0 -trimpath \
  -ldflags "-checklinkname=0 -s -w -buildid=" -o ../app/build/windows/x64/runner/Release/tayra-service.exe ./cmd/tayra-service
```

Для службы по желанию: `-X github.com/kfkmv/android-vpn-client/core/winsvc.StartFeedPubKeys=<открытые ключи>` внутри
`-ldflags` — открытые ключи Ed25519 стартовой ленты упаковки входа через бота (base64 32 байт через запятую). Без них
служба стартовую ленту не принимает (`start_feed_off`). Также по желанию: `…/winsvc.ReleaseListPubKeys=<ключи>` (открытые
ключи Ed25519 подписанного списка версий `windows/versions.json`; без них служба обновления не проверяет, `update_off`),
`…/winsvc.ReleaseMirrorURL=<адрес https>` (копия сервера загрузок для обновлений) и `…/winsvc.SigningMode=signed` —
только для сборки с подписью Authenticode у `Tayra.exe` и `tayra-service.exe` (служба тогда требует того же издателя от
интерфейса и от установщиков обновлений; по умолчанию `unsigned`).

Установщик (Inno Setup 6.4.3, один `.exe`): после двух сборок выше, на Windows

```sh
ISCC.exe /DAppVersion=<X.Y.Z> /DAppBuild=<N> /DSourceDir=<…\app\build\windows\x64\runner\Release> \
  /DIconFile=<…\app\windows\runner\resources\app_icon.ico> /DOutputDir=<папка> /DOutputName=tayra-setup-<X.Y.Z>-<N>-unsigned \
  /DSigned=0 app\windows\installer\tayra.iss
```

Он ставит программу в `C:\Program Files\Tayra`, регистрирует и запускает службу (`tayra-service.exe install`, `start`);
удаление снимает службу с её фильтрами брандмауэра, записи автозапуска всех пользователей и, по выбору, данные в
`C:\ProgramData\Tayra`. Тихо: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`; удаление с `/KEEPDATA` данные оставляет.

### Тесты

```sh
cd core && go test -tags with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0 -ldflags=-checklinkname=0 \
  -skip TestLiveProfiles ./...
cd packages/tayra_api && dart pub get && dart test
cd app && flutter pub get && flutter test
```

`TestLiveProfiles` передаёт данные через каждый протокол в отдельном сетевом пространстве имён (Linux, `unshare -n`,
root).

### Сторонние компоненты

| Компонент | Лицензия | Где |
|---|---|---|
| sing-box | GPL-3.0-or-later | `core/go.mod` |
| Xray-core | MPL-2.0 | `core/go.mod` |
| amneziawg-go | MIT | `core/go.mod` |
| Остальные модули Go и сам Go | GPL-3.0, LGPL-3.0 с исключением для статической компоновки, MPL-2.0, Apache-2.0, BSD, MIT, Unlicense — тексты в `app/assets/licenses/go/`, список в `app/assets/licenses/index.json` | `core/go.mod`, `core/go.sum` |
| Flutter, Dart и пакеты Flutter (url_launcher, shared_preferences, flutter_secure_storage, share_plus, http, crypto, cryptography, ffi, intl и их зависимости) | BSD-3-Clause, Apache-2.0, MIT — как указано в каждом пакете | `app/pubspec.yaml`, `app/pubspec.lock` |
| androidx.browser, kotlinx-coroutines-android и другие библиотеки AndroidX и Kotlin | Apache-2.0 | `app/android/app/build.gradle.kts` |
| Inno Setup 6.4.3 — только установщик Windows `tayra-setup-….exe` (его движок установки), не приложение | Inno Setup License (разрешительная, сохраняет уведомление об авторских правах Jordan Russell) | `app/windows/installer/tayra.iss` |

Все эти лицензии приложение показывает в «Настройки» → «Лицензии».
