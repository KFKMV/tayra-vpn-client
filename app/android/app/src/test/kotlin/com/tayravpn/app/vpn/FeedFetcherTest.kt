package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.SocketException
import java.net.SocketTimeoutException

/** Лента службы без сети: адреса «отвечают» по таблице теста. */
class FeedFetcherTest {
    private val log = mutableListOf<Pair<String, String>>()
    private var now = 0L
    private val addresses = SubAddresses({ now }) { level, m -> log += level to m }
    private val fetcher = FeedFetcher(addresses) { level, m -> log += level to m }
    private val asked = mutableListOf<String>()

    private val source = FeedSource(
        configUrl = "https://sub.example.net/sub/devtok11?format=native-v1",
        deviceId = 11,
        subEndpoints = listOf("https://SUB.example.org/", "http://plain.example.org", "https://sub.example.net"),
        userAgent = "TayraAndroid/0.1.0 (1)",
        timeoutSeconds = 20,
        primaryRetryMinutes = 10,
    )

    private fun http(down: Set<String> = emptySet(), answer: (String) -> HttpAnswer = { ok() }) = FeedHttp { url, _, _ ->
        asked += url
        if (down.any { url.startsWith(it) }) throw IOException("connection refused to $url")
        answer(url)
    }

    private fun ok(etag: String? = "\"e1\"", update: String? = null) = HttpAnswer(200, etag, update, "{}".toByteArray())

    @Test
    fun addressesInOrderWithoutDuplicatesOrPlainHttp() {
        val all = addresses.all(source)
        assertEquals(listOf("https://sub.example.org", "https://sub.example.net"), all.map { it.base })
        assertTrue(all[0].fromConfig && all[0].primary)
        assertTrue(log.any { it.first == "warn" && it.second.contains("#2 from /v1/config is not https") })
        assertEquals(listOf("https://a.example.org", "https://sub.example.net"),
            addresses.all(source.copy(subEndpoints = listOf("https://a.example.org"))).map { it.base })
    }

    @Test
    fun samePathAndQueryOnTheNextBase() {
        val r = fetcher.fetch(source, null, http(down = setOf("https://sub.example.org")))
        assertTrue(r is FeedFetch.Updated)
        assertEquals(
            listOf("https://sub.example.org/sub/devtok11?format=native-v1", "https://sub.example.net/sub/devtok11?format=native-v1"),
            asked,
        )
        assertTrue(addresses.usingReserve)
        // Следующий запрос — сразу с ответившего; через primaryRetryMinutes — снова сначала основной.
        asked.clear()
        fetcher.fetch(source, null, http(down = setOf("https://sub.example.org")))
        assertEquals(1, asked.size)
        now += 10 * 60_000L
        asked.clear()
        fetcher.fetch(source, null, http())
        assertEquals("https://sub.example.org/sub/devtok11?format=native-v1", asked.first())
        assertFalse(addresses.usingReserve)
        // Адресов и токена в журнале нет — только номера.
        assertTrue(log.none { it.second.contains("example") || it.second.contains("devtok") })
    }

    @Test
    fun anAnswerWithAnyStatusEndsTheSearch() {
        val r = fetcher.fetch(source, null, http { HttpAnswer(503, null, null, """{"code":"maintenance"}""".toByteArray()) })
        assertEquals(FeedFetch.Failed("maintenance", "HTTP 503"), r)
        assertEquals(1, asked.size)
        val plain = fetcher.fetch(source, null, http { HttpAnswer(404, null, null, "not found".toByteArray()) })
        assertEquals("http_404", (plain as FeedFetch.Failed).code)
    }

    @Test
    fun gatewayWithoutAPanelAnswerIsTheNextAddress() {
        val r = fetcher.fetch(source, null, http { url ->
            if (url.startsWith("https://sub.example.org")) HttpAnswer(502, null, null, "<html>bad gateway</html>".toByteArray()) else ok()
        })
        assertTrue(r is FeedFetch.Updated)
        assertEquals(2, asked.size)
        assertTrue(log.any { it.second.contains("gateway HTTP 502") })
        // 503 панели с кодом и 429 — ответы: дальше не идём.
        asked.clear()
        val m = fetcher.fetch(source, null, http { HttpAnswer(429, null, null, """{"code":"rate_limited"}""".toByteArray()) })
        assertEquals("rate_limited", (m as FeedFetch.Failed).code)
        assertEquals(1, asked.size)
    }

    @Test
    fun nobodyAnswers() {
        val r = fetcher.fetch(source, "\"e0\"", http(down = setOf("https://")))
        assertTrue((r as FeedFetch.Failed).unreached)
        assertEquals(2, asked.size)
        assertTrue(log.any { it.second.contains("none of 2 address(es) answered") })
    }

    @Test
    fun notModifiedEtagAndClientUpdate() {
        assertEquals(FeedFetch.NotModified, fetcher.fetch(source, "\"e1\"", http { HttpAnswer(304, null, null, ByteArray(0)) }))
        val u = fetcher.fetch(source, null, http { ok(update = " 140 ") }) as FeedFetch.Updated
        assertEquals(140, u.clientUpdate)
        assertEquals("\"e1\"", u.etag)
        val bad = fetcher.fetch(source, null, http { ok(update = "soon") })
        assertEquals(FeedFetch.RESPONSE_INVALID, (bad as FeedFetch.Failed).code)
        val noEtag = fetcher.fetch(source, null, http { ok(etag = null) }) as FeedFetch.Updated
        assertNull(noEtag.etag)
        assertTrue(log.any { it.first == "warn" && it.second.contains("no ETag") })
    }

    @Test
    fun aSlowAnswerIsLoggedWithItsTime() {
        // Полевой отчёт 0.1.5: ответ 304 через 20 с держал подключение без единой строки в журнале.
        var clock = 0L
        val timed = FeedFetcher(addresses, { clock }) { level, m -> log += level to m }
        val r = timed.fetch(source, "\"e1\"", FeedHttp { _, _, _ ->
            clock += 20_300
            HttpAnswer(304, null, null, ByteArray(0))
        })
        assertEquals(FeedFetch.NotModified, r)
        assertTrue(log.any { it.first == "warn" && it.second == "sub: #1/2 (primary, /v1/config) answered HTTP 304 only in 20300 ms" })
        // Не ответил — время в причине.
        timed.fetch(source, null, FeedHttp { _, _, _ ->
            clock += 5_000
            throw SocketTimeoutException("connect timed out")
        })
        assertTrue(log.any { it.second.contains("did not answer (SocketTimeoutException: connect timed out in 5000 ms)") })
    }

    @Test
    fun feedAddressWithoutSubPathIsFetchedOnlyAtItself() {
        val s = source.copy(configUrl = "https://feed.example.net/native?t=1")
        fetcher.fetch(s, null, http())
        assertEquals(listOf("https://feed.example.net/native?t=1"), asked)
        assertTrue(log.any { it.second.contains("has no /sub/ path") })
    }

    @Test
    fun errnoOfTheSocketIsLoggedWithoutTheAddress() {
        val r = fetcher.fetch(source, null, FeedHttp { url, _, _ ->
            throw SocketException("Binding socket to network 101 failed: EPERM (Operation not permitted) for $url")
        })
        assertTrue((r as FeedFetch.Failed).socketError)
        assertTrue(log.any { it.second.contains("did not answer (SocketException: Binding socket to network 101 failed: EPERM") })
        assertTrue(log.none { it.second.contains("example") || it.second.contains("devtok") })
        // Тайм-аут — не SocketException: повтора через другую сеть он не даёт.
        val t = fetcher.fetch(source, null, FeedHttp { _, _, _ -> throw SocketTimeoutException("timeout") })
        assertFalse((t as FeedFetch.Failed).socketError)
    }

    private val routes = FeedRoutes(fetcher) { level, m -> log += level to m }
    private val bound = mutableListOf<String>()
    private val viaDefault = mutableListOf<String>()

    /** Сеть под туннелем: сокет не привязывается (EPERM), как у фоновой мобильной сети на телефоне из отчёта. */
    private val refusingNetwork = FeedHttp { url, _, _ ->
        bound += url
        throw SocketException("Binding socket to network 101 failed: EPERM (Operation not permitted)")
    }
    private val defaultNetwork = FeedHttp { url, _, _ ->
        viaDefault += url
        ok()
    }

    @Test
    fun socketErrorWithoutTunnelRetriesOnTheDefaultNetwork() {
        val r = routes.fetch(source, null, refusingNetwork, defaultNetwork, tunnelUp = false)
        assertTrue(r is FeedFetch.Updated)
        assertEquals(2, bound.size)
        assertEquals(1, viaDefault.size)
        assertTrue(log.any { it.first == "warn" && it.second.contains("refused the sockets: trying the default network") })
    }

    @Test
    fun noUnderlyingNetworkGoesTheDefaultWayWithALogLine() {
        val r = routes.fetch(source, null, null, defaultNetwork, tunnelUp = false)
        assertTrue(r is FeedFetch.Updated)
        assertEquals(1, viaDefault.size)
        assertTrue(log.any { it.second.contains("network under the tunnel is not known") && it.second.contains("direct path") })
    }

    @Test
    fun tunnelUpRetriesThroughTheTunnel() {
        routes.fetch(source, null, refusingNetwork, defaultNetwork, tunnelUp = true)
        assertEquals(1, viaDefault.size)
        assertTrue(log.any { it.second.contains("trying through the tunnel") })
    }

    @Test
    fun timeoutsOnTheUnderlyingNetworkAreNotRetried() {
        val slow = FeedHttp { _, _, _ -> throw SocketTimeoutException("timeout") }
        val r = routes.fetch(source, null, slow, defaultNetwork, tunnelUp = false)
        assertTrue((r as FeedFetch.Failed).unreached)
        assertTrue(viaDefault.isEmpty())
        // Ответ сервера — тоже без повтора.
        val answered = routes.fetch(source, null, FeedHttp { _, _, _ -> HttpAnswer(404, null, null, ByteArray(0)) }, defaultNetwork, false)
        assertEquals("http_404", (answered as FeedFetch.Failed).code)
        assertTrue(viaDefault.isEmpty())
    }

    @Test
    fun splitAndNormalize() {
        assertEquals("https://sub.example.net" to "/sub/tok?format=native-v1", feedSplit("https://Sub.Example.net/sub/tok?format=native-v1"))
        assertEquals("https://h.example:8443/base", normalizeBase("HTTPS://H.example:8443/base//"))
        assertNull(normalizeBase("http://h.example"))
        assertNull(feedSplit("https://h.example/other"))
    }
}
