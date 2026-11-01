package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** «Мгновенные обновления» своим каналом: решения по ответам панели и поток без сети. */
class FeedWaitTest {
    private val log = mutableListOf<Pair<String, String>>()
    private val sink: LogSink = { level, m -> synchronized(log) { log += level to m } }

    private val source = FeedSource(
        configUrl = "https://sub.example.net/sub/devtok11?format=native-v1",
        deviceId = 11,
        subEndpoints = listOf("https://sub.example.org", "https://sub.example.net"),
        userAgent = "TayraAndroid/0.1.0 (1)",
        timeoutSeconds = 20,
        primaryRetryMinutes = 10,
    )

    private fun ok(changed: Boolean, cursor: String, reason: String) =
        WaitAnswer(200, null, """{"changed":$changed,"cursor":"$cursor","reason":"$reason"}""".toByteArray())

    private fun err(status: Int, code: String, retryAfter: String? = null) =
        WaitAnswer(status, retryAfter, """{"error":"x","code":"$code"}""".toByteArray())

    @Test
    fun waitUrlKeepsTheTokenPathAndAddsTheCursor() {
        assertEquals("https://sub.example.org/sub/devtok11/wait", waitUrl("https://sub.example.org", source.configUrl, null))
        assertEquals("https://sub.example.org/sub/devtok11/wait?since=123", waitUrl("https://sub.example.org", source.configUrl, "123"))
        assertNull(waitUrl("https://sub.example.org", "https://sub.example.net/feed?x=1", null))
        assertNull(waitUrl("https://sub.example.org", "https://sub.example.net/sub/?format=native-v1", null))
    }

    @Test
    fun answersDecideWhatComesNext() {
        val core = FeedWaitCore(sink)
        assertFalse(core.healthy)
        assertEquals(FeedWaitCore.Next.Again(0, "no_cursor"), core.onAnswer(ok(true, "100", "no_cursor"), "#1/2"))
        assertTrue(core.healthy)
        assertEquals("100", core.cursor)
        assertEquals(FeedWaitCore.Next.Again(0, null), core.onAnswer(ok(false, "180", "timeout"), "#1/2"))
        assertEquals("180", core.cursor)
        assertEquals(FeedWaitCore.Next.Again(0, "device"), core.onAnswer(ok(true, "190", "device"), "#1/2"))
        assertEquals(FeedWaitCore.Next.Again(FeedWaitParams.BACKOFF_MIN_MS), core.onAnswer(ok(false, "200", "shutdown"), "#1/2"))
        // Сбои подряд: пауза растёт и не больше предела; канал не работает — опрос возвращается.
        assertEquals(FeedWaitCore.Next.Again(5_000), core.failed("x"))
        assertFalse(core.healthy)
        assertEquals(FeedWaitCore.Next.Again(10_000), core.onAnswer(WaitAnswer(502, null, "bad gateway".toByteArray()), "#1/2"))
        assertEquals(FeedWaitCore.Next.Again(20_000), core.onAnswer(WaitAnswer(200, null, "not json".toByteArray()), "#1/2"))
        repeat(20) { core.failed("x") }
        assertEquals(FeedWaitCore.Next.Again(FeedWaitParams.BACKOFF_MAX_MS), core.failed("x"))
        // Ответ панели — сбои сброшены.
        core.onAnswer(ok(false, "300", "timeout"), "#1/2")
        assertEquals(FeedWaitCore.Next.Again(5_000), core.failed("x"))
        // Отказы с кодом.
        assertEquals(FeedWaitCore.Next.Park("instant_updates_off"), core.onAnswer(err(409, "instant_updates_off"), "#1/2"))
        assertFalse(core.healthy)
        assertEquals(FeedWaitCore.Next.Park("subscription_link_invalid"), core.onAnswer(err(404, "subscription_link_invalid"), "#1/2"))
        assertEquals(FeedWaitCore.Next.Again(60_000), core.onAnswer(err(503, "feed_wait_full", "60"), "#1/2"))
        assertEquals(FeedWaitCore.Next.Again(600_000), core.onAnswer(err(429, "rate_limited", "100000"), "#1/2"))
        assertEquals(FeedWaitCore.Next.Again(0), core.onAnswer(err(400, "feed_wait_cursor_invalid"), "#1/2"))
        assertNull(core.cursor)
        assertTrue(log.any { it.second.startsWith("instant updates are off in the device settings") })
        assertTrue(log.none { it.second.contains("devtok11") })
    }

    /** Поток: сигнал → onSignal, курсор — в следующем запросе, сбой — следующий адрес, выключено — ждёт kick, стоп. */
    @Test
    fun waiterThread() {
        val asked = LinkedBlockingQueue<String>()
        val answers = LinkedBlockingQueue<() -> WaitAnswer>()
        val signals = LinkedBlockingQueue<String>()
        val health = LinkedBlockingQueue<Boolean>()
        val addresses = SubAddresses({ 0L }, sink)
        val http = WaitHttp { url, _ ->
            asked.put(url)
            (answers.poll(5, TimeUnit.SECONDS) ?: throw IOException("test: no answer"))()
        }
        val w = FeedWaiter(http, sink, { source }, { src, n -> addresses.waitCandidate(src, n) }, { signals.put(it) }, { health.put(it) })
        answers.put { ok(true, "100", "no_cursor") }
        answers.put { throw IOException("connection reset") }
        answers.put { ok(true, "150", "device") }
        answers.put { err(409, "instant_updates_off") }
        w.start()
        assertEquals("https://sub.example.org/sub/devtok11/wait", asked.poll(5, TimeUnit.SECONDS))
        assertEquals("no_cursor", signals.poll(5, TimeUnit.SECONDS))
        assertEquals(true, health.poll(5, TimeUnit.SECONDS))
        assertEquals("https://sub.example.org/sub/devtok11/wait?since=100", asked.poll(5, TimeUnit.SECONDS))
        assertEquals(false, health.poll(5, TimeUnit.SECONDS))
        // После сбоя — пауза BACKOFF_MIN_MS и следующий адрес.
        assertEquals("https://sub.example.net/sub/devtok11/wait?since=100", asked.poll(FeedWaitParams.BACKOFF_MIN_MS + 5_000, TimeUnit.MILLISECONDS))
        assertEquals("device", signals.poll(5, TimeUnit.SECONDS))
        assertEquals(true, health.poll(5, TimeUnit.SECONDS))
        assertEquals("https://sub.example.net/sub/devtok11/wait?since=150", asked.poll(5, TimeUnit.SECONDS))
        assertEquals(false, health.poll(5, TimeUnit.SECONDS))
        // Выключено: ждёт новой ленты.
        assertNull(asked.poll(300, TimeUnit.MILLISECONDS))
        answers.put { ok(false, "200", "timeout") }
        w.kick()
        assertEquals("https://sub.example.net/sub/devtok11/wait?since=150", asked.poll(5, TimeUnit.SECONDS))
        assertEquals(true, health.poll(5, TimeUnit.SECONDS))
        assertTrue(w.healthy)
        w.stop()
        assertFalse(w.healthy)
        assertTrue(log.any { it.second == "instant updates: waiting stopped" })
    }
}
