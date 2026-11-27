package com.tayravpn.app.vpn

import android.os.Bundle
import android.os.Message

/**
 * Обмен между процессом интерфейса и службой :vpn через Messenger (docs/01-architecture.md, «Процессы»). Служба не
 * экспортируется: привязаться к ней может только само приложение.
 */
object VpnIpc {
    /** Действие привязки для управления; привязку системы (VpnService.SERVICE_INTERFACE) служба отдаёт VpnService. */
    const val ACTION_BIND_CONTROL = "com.tayravpn.app.vpn.BIND_CONTROL"

    const val MSG_REGISTER = 1
    const val MSG_UNREGISTER = 2

    /** «Подключить»: ленту и вход служба берёт сама (сохранённая лента, подбор «Авто»). */
    const val MSG_CONNECT = 3
    const val MSG_DISCONNECT = 4

    /** Запрос открытого ключа WireGuard/AmneziaWG (arg1 — номер запроса, KEY_ROTATE); ответ — MSG_WG_KEY_REPLY. */
    const val MSG_WG_KEY = 5

    /** Источник ленты (KEY_SOURCE — JSON FeedSource: адрес ленты с токеном устройства и параметры запроса). */
    const val MSG_SET_SOURCE = 6

    /** Выход из аккаунта или устройство удалено: источник и сохранённые ленты удаляются, VPN выключается. */
    const val MSG_CLEAR_SOURCE = 7

    /** Перечитать ленту сейчас (arg1 — номер запроса); ответ — MSG_FEED с тем же arg1. */
    const val MSG_REFRESH_FEED = 8

    /** Полный замер вариантов (открыта панель протоколов); итоги — в MSG_STATE. */
    const val MSG_PROBE_ALL = 9
    const val MSG_STATE = 10

    /** Ответ на MSG_WG_KEY с тем же arg1: KEY_PUBLIC_KEY или KEY_CODE (отказ с кодом, docs/05-errors.md). */
    const val MSG_WG_KEY_REPLY = 11

    /** «Вернуть»: на вариант до последнего перехода (после замера). */
    const val MSG_REVERT = 12

    /** Журнал переключений (arg1 — номер запроса); ответ — MSG_SWITCH_LOG_REPLY (KEY_LOG — JSON-массив). */
    const val MSG_SWITCH_LOG = 13
    const val MSG_SWITCH_LOG_REPLY = 14

    /**
     * Лента службы: KEY_FEED — тело (нет — ленты нет), KEY_FEED_META — JSON: etag, device_id, fetched_at, from_cache,
     * error (код последнего отказа запроса), client_update (Tayra-Client-Update), via_reserve. arg1 — номер запроса
     * MSG_REFRESH_FEED или 0 (служба сообщает сама: при привязке и при каждой новой ленте).
     */
    const val MSG_FEED = 15

    /**
     * Лента от интерфейса (arg1 — номер запроса): служба свою не получила, интерфейс взял её своим клиентом API
     * (docs/07, «Лента в службе»). KEY_FEED — тело, KEY_ETAG — ETag; ответ — MSG_FEED с тем же arg1.
     */
    const val MSG_HAND_FEED = 16

    /** Отказ «Подключить» в интерфейсе до команды службе: KEY_ERROR — код; служба пишет его в журнал переключений. */
    const val MSG_CONNECT_FAILED = 17

    /**
     * Настройки службы от интерфейса (KEY_SETTINGS — JSON ServiceSettings: checks_while_asleep, log_retention_days,
     * block_notice, block_checks, always_on_pause, connect_on_boot): при запуске интерфейса и при изменении; служба хранит их сама
     * (PowerPolicy.kt).
     */
    const val MSG_SET_SETTINGS = 18

    /** Постоянная VPN и блокировка без VPN (arg1 — номер запроса); ответ — MSG_LEAK_STATE_REPLY. */
    const val MSG_LEAK_STATE = 19

    /** Ответ MSG_LEAK_STATE: KEY_LEAK — JSON {always_on, lockdown}; нет ключа — Android не ответил (в журнале службы). */
    const val MSG_LEAK_STATE_REPLY = 20

    /**
     * Итоги проверок блокировки, ждущие интерфейса (arg1 — номер запроса); ответ — MSG_BLOCK_REPORTS_REPLY (KEY_REPORTS —
     * JSON-массив PendingBlockReport, BlockChecks.kt). Служба удаляет их только после MSG_ACK_BLOCK_REPORTS.
     */
    const val MSG_BLOCK_REPORTS = 21
    const val MSG_BLOCK_REPORTS_REPLY = 22

    /** Интерфейс поставил итоги в свою очередь отчётов: KEY_IDS — JSON-массив report_id; служба их удаляет. */
    const val MSG_ACK_BLOCK_REPORTS = 23

    /**
     * Пользователь нажал информационное уведомление (Notices.openApp → MainActivity): KEY_NOTICE_ID — номер,
     * KEY_NOTICE_KIND — вид (NoticeKind.code). Служба снимает его со строкой в журнале (NoticeRules.kt).
     */
    const val MSG_NOTICE_OPENED = 24

    /**
     * Журнал службы и ядра у самой службы (arg1 — номер запроса): при «Не хранить» (`log_retention_days` 0) он только в
     * памяти процесса :vpn, из файла его не прочитать. Ответ — MSG_SERVICE_LOG_REPLY: KEY_LOG_GZ — строки через «\n»,
     * сжатые gzip (журнал до 256 КБ не упирается в предел Binder), KEY_LOG_MODE — memory или file.
     */
    const val MSG_SERVICE_LOG = 25
    const val MSG_SERVICE_LOG_REPLY = 26

    /**
     * VPN-движки сборки (arg1 — номер запроса; раздел «О приложении»): ответ — MSG_ENGINES_REPLY, KEY_ENGINES — JSON
     * `Mobile.engines()`, тот же, что в строке журнала `vpn service created: ... engines=[...]`; нет ключа — ядро не
     * загрузилось (причина — в журнале службы).
     */
    const val MSG_ENGINES = 27
    const val MSG_ENGINES_REPLY = 28
    const val KEY_ENGINES = "engines"
    const val KEY_LOG_GZ = "log_gz"
    const val KEY_LOG_MODE = "log_mode"
    const val KEY_NOTICE_ID = "notice_id"
    const val KEY_NOTICE_KIND = "notice_kind"

    /** MSG_BLOCK_REPORTS_REPLY: PendingBlockReport.toJson(), старые первыми. */
    const val KEY_REPORTS = "reports"

    /** MSG_ACK_BLOCK_REPORTS: report_id. */
    const val KEY_IDS = "ids"

    /** MSG_SET_SETTINGS: ServiceSettings.toJson(). */
    const val KEY_SETTINGS = "settings"

    /** MSG_LEAK_STATE_REPLY: {always_on, lockdown}. */
    const val KEY_LEAK = "leak"

    /** MSG_HAND_FEED: ETag ленты (нет — без ключа). */
    const val KEY_ETAG = "etag"

    /** MSG_FEED: тело ленты native-v1 как есть. */
    const val KEY_FEED = "feed"
    const val KEY_FEED_META = "feed_meta"

    /** MSG_SET_SOURCE: FeedSource.toJson(). */
    const val KEY_SOURCE = "source"

    /** MSG_SWITCH_LOG_REPLY: записи SwitchRecord.toJson(), старые первыми. */
    const val KEY_LOG = "log"

    /**
     * MSG_STATE: JSON подбора — current (ключ входа), protocol_pinned, place_pinned, variants (входы ленты со статусом
     * и последним замером: probe {ok, millis, code, at}), last_switch (SwitchRecord). Без адресов и ключей.
     */
    const val KEY_VIEW = "view"

    /** MSG_WG_KEY: true — создать новую пару, даже если ключ уже есть (ключ занят другим устройством, новое устройство). */
    const val KEY_ROTATE = "rotate"

    /** MSG_WG_KEY_REPLY: открытый ключ (base64). Приватный ключ процесс :vpn не покидает. */
    const val KEY_PUBLIC_KEY = "public_key"

    /** MSG_WG_KEY_REPLY: код отказа. */
    const val KEY_ERROR = "error"

    private const val KEY_STATE = "state"
    private const val KEY_CODE = "code"
    private const val KEY_ACTION = "action"
    private const val KEY_SINCE = "since"

    /** Данные MSG_WG_KEY (номер запроса — в arg1 сообщения, ответ приходит с тем же arg1). */
    fun wgKeyRequest(rotate: Boolean): Bundle = Bundle().apply { putBoolean(KEY_ROTATE, rotate) }

    /** Ответ на запрос ключа [id]: открытый ключ или код отказа. */
    fun wgKeyReply(id: Int, publicKey: String?, error: String?): Message = Message.obtain(null, MSG_WG_KEY_REPLY).apply {
        arg1 = id
        data = Bundle().apply {
            publicKey?.let { putString(KEY_PUBLIC_KEY, it) }
            error?.let { putString(KEY_ERROR, it) }
        }
    }

    /** Данные MSG_HAND_FEED. */
    fun handFeedData(body: ByteArray, etag: String?): Bundle = Bundle().apply {
        putByteArray(KEY_FEED, body)
        etag?.let { putString(KEY_ETAG, it) }
    }

    /** Данные MSG_CONNECT_FAILED. */
    fun connectFailedData(code: String): Bundle = Bundle().apply { putString(KEY_ERROR, code) }

    fun noticeOpenedData(id: Int, kind: String): Bundle = Bundle().apply {
        putInt(KEY_NOTICE_ID, id)
        putString(KEY_NOTICE_KIND, kind)
    }

    /** Данные MSG_SET_SOURCE. */
    fun sourceData(json: String): Bundle = Bundle().apply { putString(KEY_SOURCE, json) }

    /** MSG_FEED: тело ленты (null — ленты нет) и сведения о ней (JSON); [id] — номер запроса или 0. */
    fun feedMessage(id: Int, body: ByteArray?, meta: String): Message = Message.obtain(null, MSG_FEED).apply {
        arg1 = id
        data = Bundle().apply {
            body?.let { putByteArray(KEY_FEED, it) }
            putString(KEY_FEED_META, meta)
        }
    }

    /** Данные MSG_SET_SETTINGS. */
    fun settingsData(json: String): Bundle = Bundle().apply { putString(KEY_SETTINGS, json) }

    /** Ответ MSG_LEAK_STATE_REPLY; [json] null — Android не ответил. */
    fun leakStateReply(id: Int, json: String?): Message = Message.obtain(null, MSG_LEAK_STATE_REPLY).apply {
        arg1 = id
        data = Bundle().apply { json?.let { putString(KEY_LEAK, it) } }
    }

    /** Ответ MSG_ENGINES: [json] — `Mobile.engines()`; null — ядро не загрузилось. */
    fun enginesReply(id: Int, json: String?): Message = Message.obtain(null, MSG_ENGINES_REPLY).apply {
        arg1 = id
        data = Bundle().apply { json?.let { putString(KEY_ENGINES, it) } }
    }

    /** Ответ MSG_BLOCK_REPORTS_REPLY. */
    fun blockReportsReply(id: Int, json: String): Message = Message.obtain(null, MSG_BLOCK_REPORTS_REPLY).apply {
        arg1 = id
        data = Bundle().apply { putString(KEY_REPORTS, json) }
    }

    /** Данные MSG_ACK_BLOCK_REPORTS. */
    fun ackBlockReportsData(idsJson: String): Bundle = Bundle().apply { putString(KEY_IDS, idsJson) }

    /** Ответ MSG_SERVICE_LOG_REPLY: строки [lines], сжатые ([gzipLines]), и режим журнала [mode]. */
    fun serviceLogReply(id: Int, gz: ByteArray, mode: String): Message = Message.obtain(null, MSG_SERVICE_LOG_REPLY).apply {
        arg1 = id
        data = Bundle().apply {
            putByteArray(KEY_LOG_GZ, gz)
            putString(KEY_LOG_MODE, mode)
        }
    }

    /**
     * Строки журнала для MSG_SERVICE_LOG_REPLY — через «\n», gzip. Больше [maxBytes] после сжатия — отбрасываются старые
     * половинами, первой строкой — сколько не передано (ответ Binder не должен превысить предел, иначе он не дойдёт).
     */
    fun gzipLines(lines: List<String>, maxBytes: Int = MAX_LOG_GZ_BYTES): ByteArray {
        var rest = lines
        var dropped = 0
        while (true) {
            val text = (if (dropped > 0) listOf("$dropped older service log line(s) are not passed (too large for one message)") else emptyList<String>()) + rest
            val out = java.io.ByteArrayOutputStream()
            java.util.zip.GZIPOutputStream(out).use { it.write(text.joinToString("\n").toByteArray(Charsets.UTF_8)) }
            if (out.size() <= maxBytes || rest.size <= 1) return out.toByteArray()
            val cut = rest.size / 2
            dropped += cut
            rest = rest.drop(cut)
        }
    }

    /** Обратно к строкам ([gzipLines]); пусто — пустой список. Не gzip — IOException. */
    fun gunzipLines(gz: ByteArray): List<String> {
        val text = java.util.zip.GZIPInputStream(gz.inputStream()).use { String(it.readBytes(), Charsets.UTF_8) }
        return if (text.isEmpty()) emptyList() else text.split("\n")
    }

    /** Предел сжатого журнала в одном сообщении: с запасом ниже предела транзакции Binder (около 1 МБ на процесс). */
    const val MAX_LOG_GZ_BYTES = 256 * 1024

    /** Ответ MSG_SWITCH_LOG_REPLY. */
    fun switchLogReply(id: Int, json: String): Message = Message.obtain(null, MSG_SWITCH_LOG_REPLY).apply {
        arg1 = id
        data = Bundle().apply { putString(KEY_LOG, json) }
    }

    /**
     * Имена состояний в сообщении — явные строки VpnState.name() (не имена классов: R8 их переименовывает); [view] —
     * JSON подбора (KEY_VIEW). Уходит видимое состояние ([shown]): регулярная проверка работающего туннеля — «Connected»
     * (docs/07-configuration.md, «Фоновая проверка не видна»); схема сообщения та же.
     */
    fun stateMessage(actual: VpnState, view: String? = null): Message = Message.obtain(null, MSG_STATE).apply {
        val state = actual.shown()
        data = Bundle().apply {
            view?.let { putString(KEY_VIEW, it) }
            putString(KEY_STATE, state.name())
            when (state) {
                is VpnState.Failed -> {
                    putString(KEY_CODE, state.code)
                    putString(KEY_ACTION, state.action.code)
                }
                is VpnState.Connected -> putLong(KEY_SINCE, state.sinceMillis)
                is VpnState.Checking -> putLong(KEY_SINCE, state.sinceMillis)
                else -> Unit
            }
        }
    }

    /** Состояние из сообщения службы; незнакомое имя — null (вызывающий пишет это в журнал). */
    fun parseState(data: Bundle): VpnState? {
        val since = if (data.containsKey(KEY_SINCE)) data.getLong(KEY_SINCE) else null
        return when (data.getString(KEY_STATE)) {
            "Disconnected" -> VpnState.Disconnected
            "Connecting" -> VpnState.Connecting
            "Probing" -> VpnState.Probing
            "Connected" -> since?.let { VpnState.Connected(it) }
            // Служба шлёт только видимую проверку (stateMessage → shown): «Checking» — проверка после неудачи.
            "Checking" -> since?.let { VpnState.Checking(it, quiet = false) }
            "Selecting" -> VpnState.Selecting
            "Reconnecting" -> VpnState.Reconnecting
            "Disconnecting" -> VpnState.Disconnecting
            "Failed" -> {
                val code = data.getString(KEY_CODE) ?: return null
                val action = data.getString(KEY_ACTION)?.let { a -> Action.entries.firstOrNull { it.code == a } } ?: return null
                VpnState.Failed(code, action)
            }
            else -> null
        }
    }
}
