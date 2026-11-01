package com.tayravpn.app.vpn

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketException
import java.net.URI
import java.net.URISyntaxException
import java.net.URL

// Тонкий клиент ленты native-v1 службы :vpn (docs/03-storage-and-secrets.md, «Лента в службе»; docs/07, «Резервные
// адреса»). Только лента по токену устройства (`GET <база>/sub/<токен>?format=native-v1` с If-None-Match): токена
// сессии у службы нет, остальной API — в интерфейсе (packages/tayra_api). Перебор базовых адресов подписок — как у
// EndpointPool интерфейса: последний ответивший — первым, возврат на основной через TAYRA_API_PRIMARY_RETRY_MINUTES,
// ответ сервера с любым статусом — это ответ (перебора нет), не дошёл (сеть, тайм-аут, TLS) — следующий адрес.
// В журнал — номер адреса и откуда он, без самого адреса.

/** Адрес-кандидат для одного запроса: база подписок, номер (с 1) и источник — для журнала. */
data class SubCandidate(val base: String, val index: Int, val total: Int, val fromConfig: Boolean) {
    val primary: Boolean get() = index == 1

    /** «#2/3 (reserve, /v1/config)» — без самого адреса. */
    val label: String
        get() = "#$index/$total (${if (primary) "primary" else "reserve"}, ${if (fromConfig) "/v1/config" else "device feed address"})"

    override fun toString(): String = "SubCandidate($label)"
}

/** Адрес без завершающего «/», запроса и фрагмента, схема и хост — строчными; не https — null. */
fun normalizeBase(raw: String): String? {
    val u = try {
        URI(raw)
    } catch (e: URISyntaxException) {
        return null
    }
    if (!"https".equals(u.scheme, ignoreCase = true) || u.host.isNullOrEmpty()) return null
    val port = if (u.port >= 0) ":${u.port}" else ""
    val path = (u.rawPath ?: "").trimEnd('/')
    return "https://${u.host.lowercase()}$port$path"
}

/** Адрес ленты `<база>/sub/<токен>?…` → база и путь от `/sub/` с запросом; другой формы — null (лента только по нему). */
fun feedSplit(configUrl: String): Pair<String, String>? {
    val u = try {
        URI(configUrl)
    } catch (e: URISyntaxException) {
        return null
    }
    val path = u.rawPath ?: return null
    val i = path.lastIndexOf("/sub/")
    if (i < 0) return null
    val base = normalizeBase("${u.scheme}://${u.rawAuthority}${path.substring(0, i)}") ?: return null
    val rest = path.substring(i) + (u.rawQuery?.let { "?$it" } ?: "")
    return base to rest
}

/**
 * Порядок базовых адресов подписок (см. начало файла). Состояние — в памяти службы: после перезапуска процесса :vpn
 * перебор начинается с основного (строка в журнале при первом переходе). Не потокобезопасен: служба зовёт его с потока
 * ленты.
 */
class SubAddresses(private val clock: () -> Long, private val log: LogSink) {
    // @Volatile — [waitCandidate] читает его с потока «Мгновенных обновлений».
    @Volatile private var preferred: String? = null
    private var preferredSince = 0L
    private var primaryTriedAt: Long? = null

    /** Последний ответ пришёл с резервного адреса — пометка «Используется резервный адрес» в интерфейсе. */
    var usingReserve = false
        private set

    /**
     * Все адреса по порядку списка: полученные из `/v1/config` (не https — пропускаются со строкой `warn`), затем база
     * адреса ленты самого устройства, если её нет среди полученных.
     */
    fun all(source: FeedSource): List<SubCandidate> {
        val out = mutableListOf<Pair<String, Boolean>>()
        source.subEndpoints.forEachIndexed { i, raw ->
            val n = normalizeBase(raw)
            if (n == null) {
                log("warn", "sub: address #${i + 1} from /v1/config is not https: skipped")
            } else if (out.none { it.first == n }) {
                out += n to true
            }
        }
        feedSplit(source.configUrl)?.first?.let { base -> if (out.none { it.first == base }) out += base to false }
        return out.mapIndexed { i, (b, fromConfig) -> SubCandidate(b, i + 1, out.size, fromConfig) }
    }

    /** Порядок для следующего запроса: последний ответивший первым; на резервном дольше [FeedSource.primaryRetryMinutes] — сначала основной. */
    fun order(source: FeedSource): List<SubCandidate> {
        val list = all(source)
        val pref = preferred ?: return list
        val i = list.indexOfFirst { it.base == pref }
        if (i < 0) {
            log("warn", "sub: the last answered address is no longer in the list: starting with the primary")
            preferred = null
            return list
        }
        if (i == 0) return list
        val p = list[i]
        val rest = list.filter { it.base != pref }
        val now = clock()
        val since = primaryTriedAt ?: preferredSince
        if (now - since >= source.primaryRetryMinutes * 60_000L) {
            primaryTriedAt = now
            log("info", "sub: ${source.primaryRetryMinutes} min on ${p.label}: trying the primary first again")
            return listOf(rest.first(), p) + rest.drop(1)
        }
        return listOf(p) + rest
    }

    /**
     * Адрес для ожидания «Мгновенных обновлений» (FeedWait.kt): последний ответивший ленте, после [attempt] сбоев подряд —
     * следующие по списку по кругу. Порядок ленты не меняет; список пуст — null.
     */
    fun waitCandidate(source: FeedSource, attempt: Int): SubCandidate? {
        val list = all(source)
        if (list.isEmpty()) return null
        val first = list.indexOfFirst { it.base == preferred }.coerceAtLeast(0)
        return list[(first + attempt) % list.size]
    }

    fun succeeded(c: SubCandidate, failedBefore: Int) {
        if (c.primary) {
            if (preferred != null) log("info", "sub: back on the primary address ${c.label}")
            preferred = null
        } else if (preferred != c.base) {
            log("warn", "sub: using ${c.label} after $failedBefore address(es) did not answer")
            preferred = c.base
            preferredSince = clock()
            primaryTriedAt = null
        } else if (failedBefore > 0) {
            log("info", "sub: the primary still does not answer: staying on ${c.label}")
        }
        usingReserve = !c.primary
    }

    fun failed(c: SubCandidate, reason: String, last: Boolean) {
        log("warn", "sub: ${c.label} did not answer ($reason)${if (last) "" else ": trying the next address"}")
    }
}

/** Итог запроса ленты. */
sealed interface FeedFetch {
    /** Новая лента: тело как есть, ETag (null — сервер не прислал), минимальная сборка из `Tayra-Client-Update`. */
    class Updated(val body: ByteArray, val etag: String?, val clientUpdate: Int?) : FeedFetch {
        override fun toString(): String = "Updated(${body.size} bytes)"
    }

    data object NotModified : FeedFetch

    /**
     * Отказ с кодом (docs/05-errors.md): `network` — ни один адрес не ответил; иначе — ответ сервера или разбора.
     * [socketError] — хотя бы один адрес не ответил с SocketException (в том числе EPERM, ENONET при привязке сокета к
     * сети): так бывает, когда сеть, через которую шёл запрос, приложению недоступна, — повтор через сеть процесса
     * по умолчанию ([FeedRoutes]).
     */
    data class Failed(val code: String, val reason: String, val socketError: Boolean = false) : FeedFetch {
        val unreached: Boolean get() = code == NETWORK
    }

    companion object {
        const val NETWORK = "network"
        const val RESPONSE_INVALID = "response_invalid"
    }
}

/**
 * Каким путём служба идёт за лентой (docs/07-configuration.md, «Лента в службе»; правила проекта, «Никаких скрытых
 * подстановок» — каждый запасной путь строкой в журнале):
 *
 * 1. Есть сеть под туннелем ([underlying] — лучшая сеть телефона без VPN, NetworkCallback службы) — запрос через неё:
 *    так лента приходит мимо VPN, даже когда туннель поднят.
 * 2. Сети под туннелем нет (callback ещё не ответил, сеть потеряна) — через сеть процесса по умолчанию ([default]):
 *    без туннеля это прямой путь, с туннелем — через туннель (пакет приложения всегда в TUN).
 * 3. Через сеть под туннелем ни один адрес не ответил:
 *    - туннель поднят ([tunnelUp]) — ещё раз через туннель (адреса подписок могут быть заблокированы снаружи);
 *    - туннеля нет, а отказ — SocketException ([FeedFetch.Failed.socketError]: сокет не привязался к сети, EPERM,
 *      ENONET) — ещё раз через сеть процесса по умолчанию: сеть, которую сообщила система, приложению недоступна
 *      (фоновая или уже уходящая мобильная сеть), а прямой путь без VPN — тот же, которым ходит интерфейс.
 *    Тайм-аут и отказ TLS через ту же сеть — без повтора: путь до адресов есть, повтор по тому же пути ничего не даст.
 */
class FeedRoutes(private val fetcher: FeedFetcher, private val log: LogSink) {
    fun fetch(source: FeedSource, etag: String?, underlying: FeedHttp?, default: FeedHttp, tunnelUp: Boolean): FeedFetch {
        if (underlying == null) {
            log("warn", if (tunnelUp) {
                "feed: the network under the tunnel is not known: requesting through the tunnel"
            } else {
                "feed: the network under the tunnel is not known: requesting through the default network of the process " +
                    "(no vpn is up, so this is the direct path)"
            })
            return fetcher.fetch(source, etag, default)
        }
        val r = fetcher.fetch(source, etag, underlying)
        if (r !is FeedFetch.Failed || !r.unreached) return r
        if (tunnelUp) {
            log("warn", "feed: no subscription address answered outside the vpn: trying through the tunnel")
            return fetcher.fetch(source, etag, default)
        }
        if (r.socketError) {
            log("warn", "feed: the network under the tunnel refused the sockets: trying the default network of the process " +
                "(no vpn is up, so this is the direct path)")
            return fetcher.fetch(source, etag, default)
        }
        return r
    }
}

/** Ответ одного адреса (статус, заголовки, тело) или «не дошёл» (IOException). */
class HttpAnswer(val status: Int, val etag: String?, val clientUpdate: String?, val body: ByteArray)

/** Один запрос на один адрес; не дошёл — IOException (тайм-аут, отказ, TLS). В тестах — заглушка. */
fun interface FeedHttp {
    fun get(url: String, etag: String?, source: FeedSource): HttpAnswer
}

/**
 * Перебор адресов и разбор ответа (см. начало файла). Адрес, который отвечал дольше [SLOW_MILLIS] (или не ответил),
 * — строкой с длительностью: долгий запрос ленты держит подключение (полевой отчёт 0.1.5: 20 с без строк в журнале).
 * [clock] — миллисекунды монотонных часов (в тестах — свои).
 */
class FeedFetcher(
    private val addresses: SubAddresses,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
    private val log: LogSink,
) {
    fun fetch(source: FeedSource, etag: String?, http: FeedHttp): FeedFetch {
        val split = feedSplit(source.configUrl)
        if (split == null) {
            log("warn", "sub: the feed address has no /sub/ path: fetched only at its own address")
            return try {
                answer(http.get(source.configUrl, etag, source))
            } catch (e: IOException) {
                FeedFetch.Failed(FeedFetch.NETWORK, "the feed address did not answer (${Redact.exception(e)})", e is SocketException)
            }
        }
        val order = addresses.order(source)
        var socketError = false
        for ((i, c) in order.withIndex()) {
            val at = clock()
            try {
                val a = http.get(c.base + split.second, etag, source)
                val took = clock() - at
                if (gatewayFailure(a)) {
                    addresses.failed(c, "gateway HTTP ${a.status} in $took ms", last = i + 1 == order.size)
                    continue
                }
                if (took >= SLOW_MILLIS) log("warn", "sub: ${c.label} answered HTTP ${a.status} only in $took ms")
                addresses.succeeded(c, failedBefore = i)
                return answer(a)
            } catch (e: IOException) {
                // Текст исключения может содержать адрес: в журнал — вид и сообщение после Redact (errno виден, адрес — нет).
                if (e is SocketException) socketError = true
                addresses.failed(c, "${Redact.exception(e)} in ${clock() - at} ms", last = i + 1 == order.size)
            }
        }
        log("warn", "sub: none of ${order.size} address(es) answered")
        return FeedFetch.Failed(FeedFetch.NETWORK, "none of ${order.size} subscription address(es) answered", socketError)
    }

    private fun answer(a: HttpAnswer): FeedFetch {
        if (a.status == 304) return FeedFetch.NotModified
        if (a.status != 200) return FeedFetch.Failed(errorCode(a), "HTTP ${a.status}")
        val update = a.clientUpdate?.trim()
        val build = update?.toIntOrNull()
        if (update != null && build == null) {
            return FeedFetch.Failed(FeedFetch.RESPONSE_INVALID, "Tayra-Client-Update header is not a build number")
        }
        if (a.etag == null) log("warn", "native-v1 feed has no ETag: the next request goes without If-None-Match")
        return FeedFetch.Updated(a.body, a.etag, build)
    }

    companion object {
        /** Ответ дольше — строка `warn` с длительностью. */
        const val SLOW_MILLIS = 1_000L
    }

    /**
     * Ответ шлюза вместо панели: 502, 503, 504 без JSON-ошибки панели с `code` (прокси или CDN не достал панель) —
     * адрес «не ответил», следующий (как у клиента API интерфейса). Ответ панели с кодом — это ответ.
     */
    private fun gatewayFailure(a: HttpAnswer): Boolean {
        if (a.status != 502 && a.status != 503 && a.status != 504) return false
        return try {
            JSONObject(String(a.body, Charsets.UTF_8)).optString("code").isEmpty()
        } catch (e: JSONException) {
            true
        }
    }

    /** Код ошибки панели из тела (`{"code": …}`), иначе `http_<статус>` — как у клиента API интерфейса. */
    private fun errorCode(a: HttpAnswer): String = try {
        JSONObject(String(a.body, Charsets.UTF_8)).optString("code").takeIf { it.isNotEmpty() } ?: "http_${a.status}"
    } catch (e: JSONException) {
        "http_${a.status}"
    }
}

/**
 * Запрос через [HttpURLConnection]; [open] — как открыть соединение (через сеть телефона мимо VPN или обычным путём).
 * Тело — не больше [MAX_FEED_BYTES]: больше — IOException (ответ не принят, следующий адрес).
 */
class UrlConnectionFeedHttp(private val open: (URL) -> HttpURLConnection) : FeedHttp {
    override fun get(url: String, etag: String?, source: FeedSource): HttpAnswer {
        val c = open(URL(url))
        try {
            c.connectTimeout = source.timeoutSeconds * 1000
            c.readTimeout = source.timeoutSeconds * 1000
            c.useCaches = false
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", source.userAgent)
            c.setRequestProperty("Accept", "application/json")
            etag?.let { c.setRequestProperty("If-None-Match", it) }
            val status = c.responseCode
            val stream = if (status >= 400) c.errorStream else c.inputStream
            val body = stream?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > MAX_FEED_BYTES) throw IOException("feed is larger than $MAX_FEED_BYTES bytes")
                }
                out.toByteArray()
            } ?: ByteArray(0)
            return HttpAnswer(status, c.getHeaderField("ETag"), c.getHeaderField("Tayra-Client-Update"), body)
        } finally {
            c.disconnect()
        }
    }

    companion object {
        /** Предел тела ленты: настоящая лента — десятки КБ. */
        const val MAX_FEED_BYTES = 4 * 1024 * 1024
    }
}
