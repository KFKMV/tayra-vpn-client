package com.tayravpn.app.vpn

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

// «Мгновенные обновления» своим каналом панели (docs/07, «Мгновенные обновления»; VPN-system docs/18, «Мгновенные
// обновления (свой канал)», internal/feedwait). Пока VPN подключён, служба держит долгий запрос
// `GET <база>/sub/<токен>/wait?since=<курсор>` через туннель: панель отвечает, как только лента устройства могла
// измениться (`changed: true` и причина), или через 80 с без изменений. По сигналу служба перечитывает ленту по ETag
// (`fetchNow("push")`) и применяет её без переподключения, как при опросе; опрос остаётся запасным путём и, пока канал
// работает, редеет до [FeedWaitParams.POLL_WITH_WAIT_MINUTES]. Каждый отказ канала — строкой журнала, и опрос
// возвращается к `update_minutes` ленты. В журнал — номер адреса подписок, без адреса и токена.

/** Пределы канала (не настраиваются; строка `instant updates defaults` в журнале при запуске службы). */
object FeedWaitParams {
    /** Срок чтения ответа: панель держит ожидание 80 с (feedwait.MaxWait), запас — на дорогу и Cloudflare. */
    const val READ_TIMEOUT_MS = 110_000

    /** Пауза после сбоя: от [BACKOFF_MIN_MS], вдвое с каждым сбоем подряд, не больше [BACKOFF_MAX_MS]. */
    const val BACKOFF_MIN_MS = 5_000L
    const val BACKOFF_MAX_MS = 300_000L

    /** Retry-After у 429 и 503 — в этих пределах (секунды); нет заголовка — как после сбоя. */
    const val RETRY_AFTER_MIN_S = 5
    const val RETRY_AFTER_MAX_S = 600

    /** Опрос ленты, пока канал работает (`update_minutes` ленты больше — он). */
    const val POLL_WITH_WAIT_MINUTES = 15

    /** Предел тела ответа: настоящий ответ — десятки байт. */
    const val MAX_BODY_BYTES = 16 * 1024

    fun describe(): String = "read_timeout_ms=$READ_TIMEOUT_MS backoff_ms=$BACKOFF_MIN_MS..$BACKOFF_MAX_MS " +
        "retry_after_s=$RETRY_AFTER_MIN_S..$RETRY_AFTER_MAX_S poll_with_wait_min=$POLL_WITH_WAIT_MINUTES"
}

/** Ответ одного запроса ожидания: статус, Retry-After и тело. */
class WaitAnswer(val status: Int, val retryAfter: String?, val body: ByteArray)

/** Один запрос ожидания; не дошёл (сеть, тайм-аут, TLS) — IOException. В тестах — заглушка. */
fun interface WaitHttp {
    fun get(url: String, source: FeedSource): WaitAnswer

    /** Оборвать запрос, который сейчас идёт (остановка канала): он кончится IOException. */
    fun cancel() {}
}

/** Адрес ожидания для адреса ленты [configUrl] на базе [base]: `<база>/sub/<токен>/wait`; не та форма — null. */
fun waitUrl(base: String, configUrl: String, cursor: String?): String? {
    val rest = feedSplit(configUrl)?.second ?: return null
    val path = rest.substringBefore('?').trimEnd('/')
    if (!path.startsWith("/sub/") || path.length <= "/sub/".length || path.count { it == '/' } != 2) return null
    return base + path + "/wait" + (cursor?.let { "?since=$it" } ?: "")
}

/**
 * Решения канала по ответам (без потоков и сети — проверяется на JVM). [now] — монотонные миллисекунды.
 * Что делать дальше — [Next]: повторить через delayMs (с сигналом «лента могла измениться» или без) или ждать [kick]
 * (настройка выключена, устройства нет).
 */
class FeedWaitCore(private val log: LogSink) {
    sealed interface Next {
        data class Again(val delayMs: Long, val signal: String? = null) : Next
        data class Park(val code: String) : Next
    }

    /** Курсор последнего ответа панели (`cursor`); null — ещё не было (первый запрос без `since`). */
    var cursor: String? = null
        private set

    /** Канал работает: последний запрос получил ответ панели 200 (читает и главный поток службы). */
    @Volatile var healthy = false
        private set

    private var failures = 0

    fun onAnswer(a: WaitAnswer, label: String): Next {
        if (a.status == 200) return onResult(a, label)
        val code = errorCode(a)
        return when {
            a.status == 409 && code == "instant_updates_off" -> {
                log("info", "instant updates are off in the device settings: the feed is polled (checked again after the next feed)")
                park(code)
            }
            a.status == 404 -> {
                log("warn", "instant updates: the panel does not know this feed address ($code): waiting stopped until the next feed")
                park(code)
            }
            a.status == 400 && code == "feed_wait_cursor_invalid" -> {
                log("warn", "instant updates: the panel did not accept the cursor: waiting again without it")
                cursor = null
                Next.Again(0)
            }
            (a.status == 429 || a.status == 503) && retryAfter(a) != null -> {
                val s = retryAfter(a)!!
                healthy = false
                log("warn", "instant updates: the panel refused for now (HTTP ${a.status} $code at $label): the feed is polled, " +
                    "waiting again in $s s")
                Next.Again(s * 1000L)
            }
            else -> failed("HTTP ${a.status} ($code) at $label")
        }
    }

    private fun onResult(a: WaitAnswer, label: String): Next {
        val o = try {
            JSONObject(String(a.body, Charsets.UTF_8))
        } catch (e: JSONException) {
            return failed("response_invalid: not JSON at $label")
        }
        val c = o.optString("cursor")
        val reason = o.optString("reason")
        if (!o.has("changed") || c.isEmpty() || !c.all { it.isDigit() } || reason.isEmpty()) {
            return failed("response_invalid: no changed, cursor or reason at $label")
        }
        cursor = c
        failures = 0
        if (!healthy) log("info", "instant updates: waiting for panel changes at $label")
        healthy = true
        if (o.optBoolean("changed")) return Next.Again(0, reason)
        return when (reason) {
            "shutdown" -> {
                log("info", "instant updates: the panel restarts: waiting again in ${FeedWaitParams.BACKOFF_MIN_MS / 1000} s")
                Next.Again(FeedWaitParams.BACKOFF_MIN_MS)
            }
            "replaced" -> {
                log("warn", "instant updates: another wait of this device replaced this one: waiting again")
                Next.Again(0)
            }
            else -> Next.Again(0) // timeout: 80 с без изменений — обычное дело, строки не нужно
        }
    }

    /** Запрос не дошёл или ответ не тот: пауза растёт с каждым сбоем подряд. */
    fun failed(reason: String): Next {
        failures++
        healthy = false
        val delay = minOf(FeedWaitParams.BACKOFF_MAX_MS, FeedWaitParams.BACKOFF_MIN_MS shl minOf(failures - 1, 16))
        log("warn", "instant updates: $reason: the feed is polled, waiting again in ${delay / 1000} s (failure $failures in a row)")
        return Next.Again(delay)
    }

    private fun park(code: String): Next {
        healthy = false
        failures = 0
        return Next.Park(code)
    }

    /** Курсор и счёт сбоев — заново (новое подключение). */
    fun reset() {
        cursor = null
        failures = 0
        healthy = false
    }

    private fun retryAfter(a: WaitAnswer): Int? =
        a.retryAfter?.trim()?.toIntOrNull()?.coerceIn(FeedWaitParams.RETRY_AFTER_MIN_S, FeedWaitParams.RETRY_AFTER_MAX_S)

    private fun errorCode(a: WaitAnswer): String = try {
        JSONObject(String(a.body, Charsets.UTF_8)).optString("code").takeIf { it.isNotEmpty() } ?: "http_${a.status}"
    } catch (e: JSONException) {
        "http_${a.status}"
    }
}

/**
 * Поток канала: запрос за запросом, пока не [stop]. [source] — источник ленты (null — ещё нет: ждать [kick]),
 * [base] — адрес подписок для запроса (последний ответивший ленте, со сменой после сбоя), [onSignal] — «лента могла
 * измениться» (причина панели), [onHealth] — канал заработал или перестал (служба меняет интервал опроса).
 */
class FeedWaiter(
    private val http: WaitHttp,
    private val log: LogSink,
    private val source: () -> FeedSource?,
    private val base: (FeedSource, Int) -> SubCandidate?,
    private val onSignal: (String) -> Unit,
    private val onHealth: (Boolean) -> Unit,
) {
    private val core = FeedWaitCore(log)
    private val lock = Object()
    private var thread: Thread? = null
    private var stopped = true
    private var kicked = false

    /** Номер запуска: поток прежнего запуска, чей запрос ещё не кончился, видит чужой номер и выходит. */
    private var generation = 0

    val healthy: Boolean get() = synchronized(lock) { core.healthy && !stopped }

    /** Начать, если ещё не идёт (новое подключение). */
    fun start() {
        synchronized(lock) {
            if (!stopped) return
            stopped = false
            kicked = false
            core.reset()
            val gen = ++generation
            thread = Thread({ run(gen) }, "tayra-feed-wait").also { it.isDaemon = true; it.start() }
        }
    }

    /** Остановить (VPN выключен, выход): текущий запрос обрывается, когда закончится или поток прервётся. */
    fun stop() {
        val t = synchronized(lock) {
            if (stopped) return
            stopped = true
            generation++
            lock.notifyAll()
            thread.also { thread = null }
        }
        t?.interrupt()
        http.cancel()
        log("info", "instant updates: waiting stopped")
    }

    /** Новая лента: канал, который ждал её (настройка выключена, устройства не было), пробует снова. */
    fun kick() {
        synchronized(lock) {
            kicked = true
            lock.notifyAll()
        }
    }

    /**
     * Поток канала. Непредвиденная ошибка не роняет процесс :vpn: строка `error` с видом ошибки, канал перестаёт
     * работать (опрос — с `update_minutes`) до следующего подключения. Ошибка после [stop] (прерванный запрос) — тихий
     * выход: канал уже остановлен.
     */
    private fun run(gen: Int) {
        try {
            loop(gen)
        } catch (e: Throwable) {
            if (isStopped(gen)) return
            log("error", "instant updates: the wait thread failed (${Redact.exception(e)}): the feed is polled until the next connect")
            core.reset()
            onHealth(false)
        }
    }

    private fun loop(gen: Int) {
        var attempt = 0
        var wasHealthy = false
        while (true) {
            val src = source()
            val next: FeedWaitCore.Next = if (src == null) {
                FeedWaitCore.Next.Park("feed_source_missing")
            } else {
                val c = base(src, attempt)
                val url = c?.let { waitUrl(it.base, src.configUrl, core.cursor) }
                if (c == null || url == null) {
                    log("warn", "instant updates: the feed address has no /sub/ path: waiting is not possible, the feed is polled")
                    FeedWaitCore.Next.Park("feed_address_unsupported")
                } else {
                    try {
                        val a = http.get(url, src)
                        if (isStopped(gen)) return
                        core.onAnswer(a, c.label)
                    } catch (e: IOException) {
                        if (isStopped(gen)) return
                        attempt++
                        core.failed("${c.label} did not answer (${Redact.exception(e)})")
                    }
                }
            }
            if (core.healthy != wasHealthy) {
                wasHealthy = core.healthy
                onHealth(wasHealthy)
            }
            when (next) {
                is FeedWaitCore.Next.Again -> {
                    next.signal?.let(onSignal)
                    if (!pause(gen, next.delayMs)) return
                }
                is FeedWaitCore.Next.Park -> if (!park(gen)) return
            }
        }
    }

    private fun isStopped(gen: Int) = synchronized(lock) { stopped || gen != generation }

    /** Пауза [ms]; false — остановлен. */
    private fun pause(gen: Int, ms: Long): Boolean = synchronized(lock) {
        if (ms > 0 && !stopped && gen == generation) {
            try {
                lock.wait(ms)
            } catch (e: InterruptedException) {
                return false
            }
        }
        !stopped && gen == generation
    }

    /** Ждать [kick]; false — остановлен. */
    private fun park(gen: Int): Boolean = synchronized(lock) {
        while (!kicked && !stopped && gen == generation) {
            try {
                lock.wait()
            } catch (e: InterruptedException) {
                return false
            }
        }
        kicked = false
        !stopped && gen == generation
    }
}

/** Запрос ожидания через [HttpURLConnection]; [open] — как открыть соединение (через туннель: сеть процесса). */
class UrlConnectionWaitHttp(private val open: (URL) -> HttpURLConnection) : WaitHttp {
    @Volatile private var current: HttpURLConnection? = null

    override fun cancel() {
        current?.disconnect()
    }

    override fun get(url: String, source: FeedSource): WaitAnswer {
        val c = open(URL(url))
        current = c
        try {
            c.connectTimeout = source.timeoutSeconds * 1000
            c.readTimeout = FeedWaitParams.READ_TIMEOUT_MS
            c.useCaches = false
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", source.userAgent)
            c.setRequestProperty("Accept", "application/json")
            val status = c.responseCode
            val stream = if (status >= 400) c.errorStream else c.inputStream
            val body = stream?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > FeedWaitParams.MAX_BODY_BYTES) throw IOException("wait answer is larger than ${FeedWaitParams.MAX_BODY_BYTES} bytes")
                }
                out.toByteArray()
            } ?: ByteArray(0)
            return WaitAnswer(status, c.getHeaderField("Retry-After"), body)
        } finally {
            current = null
            c.disconnect()
        }
    }
}
