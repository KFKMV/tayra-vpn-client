package com.tayravpn.app.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.Base64

/** Строка журнала службы: level — info, warn, error (в приложении — android.util.Log, в тестах — список). */
typealias LogSink = (level: String, message: String) -> Unit

/**
 * Откуда служба :vpn берёт ленту native-v1 (docs/03-storage-and-secrets.md, «Лента в службе»). Передаёт интерфейс
 * (MSG_SET_SOURCE) при запуске и при смене устройства; служба хранит её сама — так она получает ленту и без интерфейса
 * (always-on, перезагрузка).
 *
 * [configUrl] — адрес ленты устройства (`config_url`, в нём токен устройства: секрет); [subEndpoints] — базовые адреса
 * подписок из `GET /v1/config` (основной первым); [userAgent], [timeoutSeconds], [primaryRetryMinutes] — те же, что у
 * клиента API интерфейса (TAYRA_API_TIMEOUT_SECONDS, TAYRA_API_PRIMARY_RETRY_MINUTES, docs/07).
 */
data class FeedSource(
    val configUrl: String,
    val deviceId: Long,
    val subEndpoints: List<String>,
    val userAgent: String,
    val timeoutSeconds: Int,
    val primaryRetryMinutes: Int,
) {
    init {
        require(timeoutSeconds in 1..120) { "timeoutSeconds $timeoutSeconds is out of 1..120" }
        require(primaryRetryMinutes in 1..1440) { "primaryRetryMinutes $primaryRetryMinutes is out of 1..1440" }
    }

    /** Адрес ленты — секрет: в журнал не пишется ни он, ни адреса подписок. */
    override fun toString(): String = "FeedSource(device $deviceId, ${subEndpoints.size} subscription address(es))"

    fun toJson(): JSONObject = JSONObject()
        .put("config_url", configUrl)
        .put("device_id", deviceId)
        .put("sub_endpoints", JSONArray(subEndpoints))
        .put("user_agent", userAgent)
        .put("timeout_seconds", timeoutSeconds)
        .put("primary_retry_minutes", primaryRetryMinutes)

    companion object {
        /** Не та форма — [JSONException] или [IllegalArgumentException]. */
        fun fromJson(o: JSONObject): FeedSource {
            val subs = o.getJSONArray("sub_endpoints")
            return FeedSource(
                configUrl = o.getString("config_url"),
                deviceId = o.getLong("device_id"),
                subEndpoints = List(subs.length()) { subs.getString(it) },
                userAgent = o.getString("user_agent"),
                timeoutSeconds = o.getInt("timeout_seconds"),
                primaryRetryMinutes = o.getInt("primary_retry_minutes"),
            )
        }
    }
}

/**
 * Сохранённая лента: тело ответа панели как есть, ETag, когда получена и чьё устройство. У последней рабочей —
 * ещё и [endpoint]: вход, который по ней передавал данные (с него начинается следующее подключение).
 */
class StoredFeed(
    val deviceId: Long,
    val body: ByteArray,
    val etag: String?,
    val atMillis: Long,
    val endpoint: String? = null,
) {
    override fun toString(): String = "StoredFeed(device $deviceId, ${body.size} bytes${if (endpoint != null) ", working" else ""})"

    fun toJson(): JSONObject = JSONObject()
        .put("device_id", deviceId)
        .put("body", Base64.getEncoder().encodeToString(body))
        .put("at", atMillis)
        .also { o ->
            etag?.let { o.put("etag", it) }
            endpoint?.let { o.put("endpoint", it) }
        }

    companion object {
        fun fromJson(o: JSONObject): StoredFeed = StoredFeed(
            deviceId = o.getLong("device_id"),
            body = Base64.getDecoder().decode(o.getString("body")),
            etag = o.optString("etag").takeIf { o.has("etag") },
            atMillis = o.getLong("at"),
            endpoint = o.optString("endpoint").takeIf { o.has("endpoint") },
        )
    }
}

/**
 * Хранилище ленты службы (docs/03-storage-and-secrets.md): источник ленты ([FeedSource], с токеном устройства),
 * последняя полученная лента и последняя рабочая — каждое отдельным секретом [Secrets] (в приложении — файлы
 * `noBackupFilesDir/vpn/<имя>`, зашифрованные ключом Keystore). Писатель один — служба.
 *
 * Явные запасные пути (docs/07): запись не читается или испорчена — удаляется со строкой `error` в журнале; лента
 * другого устройства (выход, новое устройство) — удаляется со строкой `warn`; источник другого устройства — обе ленты
 * удаляются. Отказ записи — исключение вызывающему (он пишет в журнал: лента работает до перезапуска службы).
 */
class FeedStore(private val secrets: Secrets, private val log: LogSink) {
    fun source(): FeedSource? = load(SOURCE) { FeedSource.fromJson(it) }

    /**
     * Новый источник. Другое устройство — обе ленты удаляются (у другого устройства свои ноды и ключи). Ответ — true,
     * если источник изменился (вызывающий перечитывает ленту).
     */
    fun setSource(s: FeedSource): Boolean {
        val old = source()
        if (old == s) return false
        if (old != null && old.deviceId != s.deviceId) {
            log("warn", "feed source: device ${old.deviceId} -> ${s.deviceId}: saved feeds of the previous device are removed")
            dropFeeds()
        }
        secrets.write(SOURCE, s.toJson().toString().toByteArray())
        log("info", "feed source saved: device ${s.deviceId}, ${s.subEndpoints.size} subscription address(es) from /v1/config")
        return true
    }

    /** Выход из аккаунта или устройство удалено: источник и обе ленты удаляются. */
    fun clear() {
        secrets.delete(SOURCE)
        dropFeeds()
        log("info", "feed source and saved feeds removed")
    }

    /** Последняя полученная лента устройства [deviceId] (другого устройства — удаляется). */
    fun last(deviceId: Long?): StoredFeed? = feed(LAST, deviceId)

    fun saveLast(f: StoredFeed) = secrets.write(LAST, f.toJson().toString().toByteArray())

    /** Последняя лента, по которой VPN передавал данные, и её вход. */
    fun working(deviceId: Long?): StoredFeed? = feed(WORKING, deviceId)

    fun saveWorking(f: StoredFeed) {
        require(f.endpoint != null) { "a working feed needs its endpoint" }
        secrets.write(WORKING, f.toJson().toString().toByteArray())
    }

    private fun feed(name: String, deviceId: Long?): StoredFeed? {
        val f = load(name) { StoredFeed.fromJson(it) } ?: return null
        if (deviceId != null && f.deviceId != deviceId) {
            log("warn", "saved feed $name is of another device (${f.deviceId}, now $deviceId): removed")
            secrets.delete(name)
            return null
        }
        return f
    }

    private fun dropFeeds() {
        secrets.delete(LAST)
        secrets.delete(WORKING)
    }

    private fun <T> load(name: String, parse: (JSONObject) -> T): T? {
        val raw = try {
            secrets.read(name)
        } catch (e: SecretUnreadable) {
            log("error", "saved $name is not readable and is removed: ${e.message}")
            secrets.delete(name)
            return null
        } ?: return null
        // Текст исключения разбора может содержать значение поля (адрес ленты с токеном): в журнал — только его вид.
        return try {
            parse(JSONObject(String(raw, Charsets.UTF_8)))
        } catch (e: JSONException) {
            log("error", "saved $name is damaged (${e.javaClass.simpleName}) and is removed")
            secrets.delete(name)
            null
        } catch (e: IllegalArgumentException) {
            log("error", "saved $name is damaged (${e.javaClass.simpleName}) and is removed")
            secrets.delete(name)
            null
        }
    }

    companion object {
        const val SOURCE = "feed_source"
        const val LAST = "feed_last"
        const val WORKING = "feed_working"
    }
}
