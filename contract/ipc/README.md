# Канал Tayra.exe ↔ служба TayraVpn (Windows), протокол 1

Схема сообщений — [`ipc-v1.schema.json`](ipc-v1.schema.json) (JSON Schema 2020-12). Её читают тесты обеих сторон и
сверяют со своим кодом: Go — `core/winsvc/contract_test.go` (методы, события, коды ошибок, версия, предел кадра, имена
каналов, поля ответов), Dart — `app/test/windows_pipe_test.dart` (то же для
`PipeVpnBridge`). Меняется протокол — меняется схема, `ProtocolVersion` (Go) и `ipcProtocolVersion` (Dart) вместе;
тесты не дают разойтись. Устройство канала, права и проверки — `docs/08-windows-architecture.md`, «Канал».

## Каналы

| Канал | Для чего |
|---|---|
| `\\.\pipe\TayraVpn\cmd` | Запрос — ответ. Интерфейс открывает соединение на команду (или на несколько подряд) и закрывает |
| `\\.\pipe\TayraVpn\events` | События службы: после `hello` — сразу `status`, затем каждое изменение. Односторонний: кадр клиента после `hello` закрывает соединение |

ACL обоих — `PipeSDDL` (`core/winsvc/sid.go`): Network — запрет, SYSTEM и администраторы — полный доступ, Interactive
Users — чтение и запись данных без `FILE_CREATE_PIPE_INSTANCE`. Клиент открывает канал `CreateFileW` с доступом
`GENERIC_READ | FILE_WRITE_DATA` и флагами `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.

## Кадр

4 байта — длина тела, `uint32` little-endian; затем тело — UTF-8 JSON одного сообщения. Пределы разные: большой — только
у кадров службы (их читает интерфейс), у запросов — свой у каждого метода (внешний аудит 03.11.2026: раньше любой
локальный процесс мог заставить службу выделить до 16 МиБ на соединение ещё до проверки клиента).

| Кадр | Предел | Константа (Go / Dart) |
|---|---|---|
| Службы: ответ, событие | 16 МиБ (16 777 216) — журнал `log.read` до 6 МиБ, лента `feed.state` | `MaxFrame` / `ipcMaxFrame`, `x-max-frame` |
| Первый кадр клиента (`hello`) | 4 КиБ (4096) | `MaxHelloFrame` / `ipcMaxHelloFrame`, `x-max-hello-frame` |
| Запрос после `hello` | 16 КиБ (16 384) | `MaxRequestFrame` / `ipcMaxRequestFrame`, `x-max-request-frame` |
| Запрос `feed.start` | 2 МиБ (2 097 152): лента до 1 МиБ в base64 (1 398 104 байт) с подписью, сроком и JSON | `MaxRequestFrameFor` / `ipcMaxRequestFrameByMethod`, `x-max-request-frame-by-method` |
| Лента `feed.start` после декодирования base64 | 1 МиБ (1 048 576) | `MaxStartFeedBytes` / `ipcMaxStartFeedBytes`, `x-max-start-feed-bytes` |
| Тела запросов всех соединений вместе | 4 МиБ (4 194 304): два самых больших `feed.start` сразу или один и обычные запросы на всех 32 соединениях (2 МиБ + 32 × 16 КиБ) | `RequestBudget` / `ipcRequestBudget`, `x-request-budget` |
| Тело после заголовка | за 10 с (`hello` — в срок `hello`, 5 с) | `FrameBodyTimeout` |

Длина 0 или больше предела — ошибка `ipc_frame_too_large`. Заголовок длиннее самого большого предела запроса (2 МиБ)
или памяти под тело сейчас нет (бюджет занят другими запросами) — ответ и закрытие соединения: тело не читается, память
под него не берётся. Запрос в пределах 2 МиБ, но больше предела своего метода, — ответ `ipc_frame_too_large` с тем же
`id`, соединение живо. Интерфейс проверяет предел метода сам, до отправки (`encodeFrame`). Кадр клиента в канале
событий служба не читает вовсе: только заголовок, затем закрытие.

Лента `feed.start` (с 03.11.2026, решение владельца) — до 1 МиБ после декодирования; больше — `start_feed_invalid`,
лента не урезается (подпись — над всеми байтами) и не сохраняется. Служба проверяет длину base64 **до** декодирования
(длиннее 1 398 104 знаков — отказ, память под ленту не берётся) и настоящую длину ленты **после** (у base64 той же
длины лента бывает на 1–2 байта больше предела). Интерфейс отказывает тем же кодом до кодирования и отправки
(`feedStartParams`). Стартовая лента упаковки бота — несколько КиБ (вся упаковка — одно сообщение Telegram, VPN-system
`appbootstrap.MaxText`), так что предел — с большим запасом (замеры — docs/08, «Канал»).

## Сообщения

Запрос: `{"id": 7, "method": "status", "params": {…}}` — `id` выбирает клиент (ответ несёт тот же), `params` — объект
или нет. Незнакомое поле — `ipc_frame_invalid` (опечатка не становится значением по умолчанию).

Ответ: `{"id": 7, "result": …}` или `{"id": 7, "error": {"code": "…", "message": "…"}}` — ровно одно из двух.
`message` — английский текст для журнала; пользователю интерфейс показывает текст по `code` (ARB `error<Код>`).

Событие: `{"event": "status", "data": …}`.

## Порядок

1. Клиент подключается и первым кадром шлёт `hello`: `{"protocol": 1, "build": "0.1.20+21"}`.
2. Служба читает **только 4 байта заголовка** первого кадра и проверяет клиента (олицетворение возможно только после
   чтения, заголовка для этого хватает; тело — только у принятого клиента и не больше 4 КиБ): образ — `<папка службы>\Tayra.exe` (или `tayra-service.exe` той же папки, запущенный с повышением, — команда
   администратора),
   интерактивная сессия (не 0) — та же у процесса и токена, пользователь токена — пользователь этой сессии
   (`WTSQueryUserToken`), уровень — «идентификация». Не принят — `ipc_client_rejected` (`id` ответа — 0: номер `hello`
   в непрочитанном теле) и закрытие; причина — только в журнале службы. Версий и сборки такой клиент не узнаёт.
3. `protocol` не 1 — `ipc_version_mismatch` (в `message` — обе версии) и закрытие.
4. Ответ `hello`: `{"protocol": 1, "build": "<сборка службы>", "core": "<tayra-core>", "signed": false}`. `signed` —
   служба подписана и проверяет издателя клиента (`WinVerifyTrust`); до OV-сертификата — `false`.
5. Дальше — запросы. `hello` второй раз — `ipc_hello_required` (соединение живо), незнакомый метод — `ipc_method_unknown`.

Первый кадр нужно прислать за 5 с (`HelloTimeout`), иначе соединение закрывается.

## Методы протокола 1

Протокол 1 дополнен командами VPN в W1, командами устройства, ленты и журнала в W2, `boot.connect` в W3 и `update.*` в W4 до первого
выпуска Windows (выпущенных клиентов протокола 1 нет, интерфейс и служба всегда из одной сборки), поэтому версия не
поднималась.

| Метод | Параметры | Ответ |
|---|---|---|
| `hello` | `protocol`, `build` | `protocol`, `build`, `core`, `signed` |
| `status` | — | состояние службы (ниже) |
| `connect` | — | `{}` сразу; ход подключения — событиями `status`. Место и вариант — выбор устройства в ленте (`choice`), как на Android: вход по каналу не передаётся |
| `disconnect` | — | `{}`; прерывает идущее подключение, снимает kill switch |
| `device.set` | `feed_url` — адрес ленты устройства `https://…` с токеном | `{}`; служба хранит его под DPAPI (`state\feed_source.bin`); не `https://хост/…` — `feed_source_invalid` |
| `device.clear` | — | `{}`; адрес ленты и сохранённая лента удаляются, VPN отключается |
| `wg.key` | `rotate` (по умолчанию `false`) | `public_key` — открытый ключ WireGuard/AmneziaWG устройства для `PUT /v1/devices/{id}/wg-key`; приватный ключ из службы не выходит |
| `device.id` | — | `device_id` — идентификатор устройства этого компьютера (`win-` и 32 знака hex: случайный, создан службой один раз, `state\device_id` под DPAPI) для `Tayra-Device-Id` и пробного периода; `model` — «Производитель Модель» из BIOS или `Windows PC` (имя устройства по умолчанию). Не создался или не сохранился — `device_id_unavailable` |
| `feed.state` | — | Сохранённая лента службы для экранов (`feedResult`): `body` — лента native-v1 в base64 (нет ленты — поля нет), `etag`, `fetched_at_ms`, `from_cache` — последний запрос её не подтвердил, `error_code` — код отказа последнего запроса (`network`, `http_<статус>`, `response_invalid`, `feed_source_missing`) |
| `feed.refresh` | — | Запрос ленты по ETag сейчас (до 20 с) и итог — тот же `feedResult`; отказ панели — не ошибка, а `error_code` с сохранённой лентой. Новая лента — `feed_rev` в состоянии растёт |
| `log.read` | — | `lines` — строки `log\service.log*` (при «Не хранить» — строки этого запуска из памяти), старые первыми, до 6 МиБ (больше — последние, первая строка — сколько не вошло) |
| `log.retention` | `days` — `log_retention_days` приложения: `0`, `1`, `3`, `7`, `14`, `30` | `days` — срок, который журнал службы применяет теперь, `changed` — изменился ли он. Служба хранит срок в `state\log_retention.bin` и применяет сама (docs/07, «Служба Windows»); другое значение — `ipc_frame_invalid` |
| `feed.start` | `feed` — лента native-v1 из упаковки входа через бота (base64, байты как подписаны), `expires` — срок упаковки (секунды Unix), `sig` — подпись панели Ed25519 (base64url) | `feedResult` принятой ленты. Подпись — над `tayra-start-feed-v1\n<адрес ленты устройства у службы>\n<expires>\n<лента>`; служба проверяет её ключами своей сборки сама. Отказы: `start_feed_off` (ключей в сборке нет), `start_feed_invalid`, `start_feed_signature_invalid`, `start_feed_expired`, `feed_source_missing` (не было `device.set`) |
| `boot.connect` | `enabled` — `vpn_connect_on_boot` приложения («Подключать VPN при включении компьютера», W3) | `enabled` — значение, которое служба хранит теперь, `changed` — изменилось ли оно; `problem` (необязательное) — запись службы была повреждена до этого вызова (причина), `recovered` — тогда служба брала последнюю исправную копию (иначе — «выключено»); вызов записал настройку заново (аудит D1, 03.11.2026). Служба хранит его в `state\boot_connect.bin` и при первом своём запуске после включения Windows подключает VPN сама по сохранённой ленте; интернет закрыт с запуска службы до подключения (`kill_switch: holding`, `boot_connect`), отказ его не снимает — повторы до подключения или `disconnect` (docs/08, «Подключение при включении компьютера») |
| `update.check` | `channel` — `stable` или `beta` (настройка `update_channel`, W4) | Состояние обновления (`updateState`) сразу после начала проверки; итог — в `update.state`. Список `windows/versions.json`, его подпись, срок и откат служба проверяет сама (docs/08, «Обновление») |
| `update.install` | `channel`, `version_code` — выпуск, который показала последняя проверка | Состояние после начала: служба скачивает установщик в свою папку, сверяет размер, SHA-256 и (где положено) Authenticode и тихо запускает его; другой выпуск — `update_not_available`. Адреса и пути по каналу не передаются |
| `update.cancel` | — | Состояние; идёт загрузка — она отменяется, файл удаляется |
| `update.state` | — | `phase` (`off`, `idle`, `checking`, `up_to_date`, `available`, `downloading`, `verifying`, `installing`), `channel`, `installed_code`, `release` (версия, номер сборки, дата, размер, SHA-256, `authenticode`, заметки; без адреса) или `null`, `received`, `from_mirror`, `error` (`code`, `message`) или `null`, `checked_at_ms`, `authenticode` (`required` или `if_signed`). Отказ не меняет фазу на «ошибку»: фаза — та, с которой действие началось |

**Состояние службы** (`status` и событие `status`): `state` — `disconnected`, `connecting`, `probing`, `connected`,
`reconnecting`, `disconnecting`, `failed`; `error_code` — код отказа (docs/05-errors.md); `connect_step` — `feed` или
`servers`; `current` — ключ варианта «нода/id»; `connected_since_ms`; `kill_switch` — `off`, `on` (фильтры WFP стоят,
туннель работает), `holding` (фильтры стоят без туннеля: интернет закрыт до подключения или «Отключить») и
`kill_switch_reason` — `connection_lost`, `service_restarted`, `remove_failed`, `boot_connect` (интернет закрыт с
включения компьютера до подключения: «Подключать VPN при включении компьютера», docs/08); `feed_source` — у службы есть адрес ленты;
`variants` — входы ленты без адресов и ключей (`key`, `country`, `city`, `profile`, `profile_label`, `choice_place`,
`choice_protocol`, `status`); `place_pinned`, `protocol_pinned` — в ленте выбраны место и протокол (не «Авто»);
`feed_rev` — номер сохранённой ленты (растёт с новой лентой и при её удалении: интерфейс перечитывает `feed.state`);
`settings_apply` — итог применения новых настроек устройства работающим VPN (`at_ms`, `result` — `applied`, `pending`,
`failed`, `code` при отказе; как `settingsApply` службы Android; нет — с запуска службы такого не было; docs/08, «Служба:
автомат»); `direct_net` — итог проверки сети мимо туннеля, пока VPN не подключён и kill switch снят (`result` — `ok`,
`no_network`, `dns_failed`, `tcp_blocked`, `feed_unreachable`; `at_ms`; `blockers` — до 5 имён provider WFP других
программ с фильтрами блокировки на ALE connect, только имена; нет поля — проверки не было или VPN с тех пор подключался;
docs/08, «Проверка сети без VPN»); `owner` — кем вызывающий приходится владельцу устройства: `none` (устройства нет), `self` (он его передал; у команды
администратора — всегда), `other` (другой пользователь Windows) — своё у каждого подписчика событий; `core`, `build`, `protocol`, `engines` — движки сборки, как `engines()` на Android (`name`,
`engines`, `profiles`, `module`, `version`, `license`, `built`, `takes`). Адреса ленты, адресов нод, ключей и конфигов
в состоянии нет.

**Кто может вызывать.** Интерфейс `Tayra.exe` из папки службы и команда администратора — `tayra-service.exe` из той же
папки, запущенный с повышением (диагностика: `set-device`, `connect`, `disconnect`, `status`, `wg-key`, `clear-device`, `log`;
docs/08, «Команды администратора»). **Владелец устройства** — пользователь Windows, который передал устройство
(`device.set`): пока он есть, `connect`, `disconnect`, `device.set`, `device.clear`, `wg.key`, `device.id`,
`feed.state`, `feed.refresh`, `log.read`, `log.retention`, `feed.start`, `boot.connect`, `update.*` другому пользователю отвечают `vpn_not_owner`,
`hello` и `status` — всем; **исключение** (решение 01.11.2026): пока `kill_switch` — `holding` (VPN владельца оставил
компьютер без интернета), другому пользователю можно `disconnect` — и только его, строкой журнала службы с номером
сессии; команде администратора — всё (docs/08, «Владелец устройства и другие пользователи Windows»). Набор команд узкий:
конфиг, маршруты и адреса служба берёт из ленты сама, произвольный конфиг, лента, адрес или маршрут по каналу не
принимается (docs/08, «Почему именованный канал»); лента идёт из службы — интерфейсу владельца, единственное исключение —
стартовая лента упаковки бота с подписью панели, которую служба проверяет ключом своей сборки (`feed.start`). Остальные
команды интерфейса (прочие настройки службы Android, замеры по запросу, «Вернуть», журнал переключений…)
`PipeVpnBridge` отклоняет сам ошибкой `not_supported_on_windows` или пишет строку журнала, не обращаясь к службе.

## Коды ошибок канала

`ipc_version_mismatch`, `ipc_client_rejected`, `ipc_hello_required`, `ipc_method_unknown`, `ipc_frame_invalid` (в том
числе незнакомое поле в `params`), `ipc_frame_too_large`, `internal_error`, `vpn_not_owner` (устройство у другого
пользователя Windows), `start_feed_off`, `start_feed_invalid`, `start_feed_signature_invalid`, `start_feed_expired`
(`feed.start`), коды обновления `update_*` (`update.*`, docs/05-errors.md, «Обновления Windows»); плюс коды ядра (`core/coreerr`) и службы (`core/service`: `feed_source_invalid`,
`wg_key_store_failed`; `core/winsvc`: `device_id_unavailable`) тем же полем. Описание и что делать —
`docs/05-errors.md`, «Служба Windows».
