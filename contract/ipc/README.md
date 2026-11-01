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
| `\\.\pipe\TayraVpn\events` | События службы: после `hello` — сразу `status`, затем каждое изменение (W1). Односторонний: кадр клиента после `hello` закрывает соединение |

ACL обоих — `PipeSDDL` (`core/winsvc/sid.go`): Network — запрет, SYSTEM и администраторы — полный доступ, Interactive
Users — чтение и запись данных без `FILE_CREATE_PIPE_INSTANCE`. Клиент открывает канал `CreateFileW` с доступом
`GENERIC_READ | FILE_WRITE_DATA` и флагами `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.

## Кадр

4 байта — длина тела, `uint32` little-endian, от 1 до 16 777 216 (16 МиБ); затем тело — UTF-8 JSON одного сообщения.
Длина 0 или больше предела — ошибка `ipc_frame_too_large`, и служба закрывает соединение (тело не читается).

## Сообщения

Запрос: `{"id": 7, "method": "status", "params": {…}}` — `id` выбирает клиент (ответ несёт тот же), `params` — объект
или нет. Незнакомое поле — `ipc_frame_invalid` (опечатка не становится значением по умолчанию).

Ответ: `{"id": 7, "result": …}` или `{"id": 7, "error": {"code": "…", "message": "…"}}` — ровно одно из двух.
`message` — английский текст для журнала; пользователю интерфейс показывает текст по `code` (ARB `error<Код>`).

Событие: `{"event": "status", "data": …}`.

## Порядок

1. Клиент подключается и первым кадром шлёт `hello`: `{"protocol": 1, "build": "0.1.20+21"}`.
2. Служба читает кадр и проверяет клиента (олицетворение возможно только после чтения): образ — `<папка службы>\Tayra.exe`,
   интерактивная сессия (не 0) — та же у процесса и токена, пользователь токена — пользователь этой сессии
   (`WTSQueryUserToken`), уровень — «идентификация». Не принят — `ipc_client_rejected` и закрытие; причина — только в
   журнале службы. Версий и сборки такой клиент не узнаёт.
3. `protocol` не 1 — `ipc_version_mismatch` (в `message` — обе версии) и закрытие.
4. Ответ `hello`: `{"protocol": 1, "build": "<сборка службы>", "core": "<tayra-core>", "signed": false}`. `signed` —
   служба подписана и проверяет издателя клиента (`WinVerifyTrust`); до OV-сертификата — `false`.
5. Дальше — запросы. `hello` второй раз — `ipc_hello_required` (соединение живо), незнакомый метод — `ipc_method_unknown`.

Первый кадр нужно прислать за 5 с (`HelloTimeout`), иначе соединение закрывается.

## Методы протокола 1

| Метод | Параметры | Ответ |
|---|---|---|
| `hello` | `protocol`, `build` | `protocol`, `build`, `core`, `signed` |
| `status` | — | `state` (в W0 — только `disconnected`), `core`, `build`, `protocol`, `engines` — движки сборки, как `engines()` на Android (`name`, `engines`, `profiles`, `module`, `version`, `license`, `built`, `takes`) |

Остальные команды интерфейса (подключить, отключить, лента, настройки…) служба получит в W1–W2; до тех пор
`PipeVpnBridge` отвечает на них сам ошибкой `not_supported_on_windows`, не обращаясь к службе. Набор команд службы
останется узким: «подключить к месту X / отключить / состояние / журнал» — конфиг и маршруты служба берёт из ленты сама,
произвольный конфиг по каналу не принимается (docs/08, «Почему именованный канал»).

## Коды ошибок канала

`ipc_version_mismatch`, `ipc_client_rejected`, `ipc_hello_required`, `ipc_method_unknown`, `ipc_frame_invalid`,
`ipc_frame_too_large`, `internal_error`; плюс коды ядра (`core/coreerr`) тем же полем. Описание и что делать —
`docs/05-errors.md`, «Служба Windows».
