# Очистка журнала: общие примеры

| Файл | Что в нём | Источник |
|---|---|---|
| [`redact_cases.json`](redact_cases.json) | Общий набор панели и клиента: `name`, `input`, `expected` (метки панели), `counts` (необязательно: замены по видам) | **Панель**: копия VPN-system `internal/clientreports/testdata/redact_cases.json` без правок. Файлы должны совпадать байт в байт: меняется набор — сначала на панели, затем копия сюда |
| [`redact_cases_client.json`](redact_cases_client.json) | Примеры клиента: стек службы Windows и сбоя службы Android, пути и имена файлов Windows, следствия политики для журнала ядра; плюс поле `expected_core` | Этот репозиторий |

Их читают тесты всех трёх реализаций клиента:

| Реализация | Где работает | Что сверяется | Тест |
|---|---|---|---|
| `app/lib/src/support/redact.dart` (`redactLog`) | выгрузка журнала: «Отправить в поддержку» и «Поделиться» (`support_screen.dart`, `_log` — оба пути) | `expected` и `counts` обоих файлов | `app/test/redact_test.dart` |
| `core/redact` (`redact.Line`) | ядро: журнал движков, стек паники; служба Windows | `expected` набора панели в метках ядра, `expected_core` примеров клиента | `core/redact/redact_test.go` |
| `Redact.kt` (`Redact.line`) | служба Android: тексты исключений, стек необработанного исключения | то же, что ядро | `app/android/app/src/test/kotlin/com/tayravpn/app/vpn/RedactTest.kt` |

Метки разные: у выгрузки — виды панели (`[ipv4]`, `[ipv6]`, `[key]`, `[email]`, …; `redacted` в ответе
`POST /v1/devices/{id}/diagnostics`), у ядра и службы Android — `[ip]`, `[secret]`, `[url]`, `[email]`, `[uuid]`,
`[host]` (docs/02-engines.md). Ожидаемое панели тесты ядра и Kotlin переводят в метки ядра (`coreMarks`: `[ipv4]`,
`[ipv6]` и `[[ipv6]]` — ядро заменяет адрес вместе со скобками — в `[ip]`, `[key]` — в `[secret]`); в остальном итог
должен совпадать. Незнакомое поле тест Go не принимает (опечатка не превращается в пропущенную проверку).

## Имена хостов: одна политика с панелью

Имя хоста — метки через точку (буквы любого алфавита, цифры, `_`, дефис не по краям) и последняя метка из букв или
punycode (`xn--…`) — заменяется **в любом регистре и алфавите**: DNS регистр не различает, `edge.example.CoM`,
`node.example.Cloud`, `_acme-challenge.example.com` и `пример.рф` — такие же хосты, как `edge.example.com`. До
03.11.2026 все три реализации оставляли имя, если последняя часть «похожа на имя типа» (заглавная и строчные), и такие
хосты попадали в журнал (внешний аудит 03.11.2026).

Остаётся только то, что узнаётся **по виду строки** (как `keepHost` панели):

- строка трассировки Java/Kotlin: `at com.foo.Bar.baz(Bar.kt:12)` (в скобках — файл `.java`, `.kt`, `.kts`, `.scala`,
  `.groovy` с номером строки, `Unknown Source`, `Native Method` или `SourceFile`);
- строка трассировки Go во всю строку: `pkg/path.(*Type).Method(0x…)`, `main.main()`, `(...)`, и
  `created by pkg.Func [in goroutine N]`;
- путь к файлу: слово с `/`, `~/`, `./`, `../` или `C:\` в начале (не `//` и не `\\` — это адрес);
- имя исключения или ошибки: пакет строчными и тип с окончанием `Exception` или `Error`
  (`java.net.UnknownHostException`, `*net.OpError`) — зон DNS с такими окончаниями нет;
- поле настроек после индекса: `outbounds[0].tls.server_name`;
- имя файла с расширением из списка (`apk conf dart dat db go gz java js json kt kts log toml txt xml yaml yml`) или
  библиотека `lib<имя>.so`; `.so` и `.zip` — настоящие зоны DNS, поэтому `edge.example.so` — хост.

Имя класса или типа в другом месте строки (`service com.tayra.vpn.TunnelService started`, `*proxyman.InboundConfig is
not registered`, `failed in conf.Build()`) заменяется намеренно: лишняя пометка безопаснее пропущенного адреса. Так же —
имена файлов с расширениями не из списка (`tayra-service.exe`, `wintun.dll`) и место в исходнике стека Go без `/` в
начале (`github.com/…/session.go:381` сборки с `-trimpath`: `[host]/…/session.go:381`).

## Как менять

Правило меняется у панели и всех трёх реализаций клиента вместе; набор `redact_cases.json` — только копией с панели.
Новый пример клиента — в `redact_cases_client.json`, с обоими итогами; итог берётся из реализации и проверяется глазами
(что заменено и что осталось), а не копируется вслепую.
