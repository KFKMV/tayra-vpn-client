package com.tayravpn.app.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class BlockChecksTest {
    private class MemoryFile(var text: String? = null, val failWrite: Boolean = false) : TextFile {
        override fun read(): String? = text

        override fun delete(): Boolean {
            text = null
            return true
        }

        override fun write(text: String) {
            if (failWrite) throw IOException("disk full")
            this.text = text
        }
    }

    private val log = mutableListOf<Pair<String, String>>()
    private val sink: LogSink = { l, m -> log += l to m }
    private val p = BlockCheckParams.DEFAULT

    private fun v(key: String, profile: String = "trojan", country: String = "DE", city: String = "Frankfurt") =
        Variant(key, key.substringBefore('/'), country, city, profile, profile, true, true, "")

    /** Итог ядра (tunnel.BlockCheckResult) — тем же JSON, что отдаёт Tunnel.blockCheck. */
    private fun coreJson(key: String, verdict: String, affected: List<String> = listOf(key), results: List<String>? = null): String {
        val rs = results ?: listOf("ok", "reset", "reset", "tls_error", "ok", "skipped")
        val checks = JSONArray()
        rs.forEachIndexed { i, r ->
            val c = JSONObject().put("check", i + 1).put("result", r)
            if (r != "skipped") c.put("ms", 120L + i)
            if (i == 5 && r == "frozen") c.put("bytes", 16384L).put("detail", "stall")
            checks.put(c)
        }
        return JSONObject().put("key", key).put("class", "panel_tls").put("checks", checks).put("verdict", verdict)
            .put("neutral", "not_needed").put("dns", "not_needed").put("affected", JSONArray(affected)).put("millis", 900L)
            .toString()
    }

    @Test
    fun defaultsAreExplicitAndGoToTheCore() {
        val o = JSONObject(p.coreOptions())
        assertEquals(
            setOf("timeout_ms", "neutral_address", "neutral_name", "transfer_url", "transfer_bytes", "stall_ms", "transfer_timeout_ms"),
            o.keys().asSequence().toSet(),
        )
        assertEquals("1.1.1.1:443", o.getString("neutral_address"))
        assertEquals("one.one.one.one", o.getString("neutral_name"))
        assertEquals(5000, o.getInt("timeout_ms"))
        assertTrue(p.describe().contains("block_check_interval_s=1800"))
        assertThrows(IllegalArgumentException::class.java) { p.copy(stallMillis = p.transferTimeoutMillis) }
        assertThrows(IllegalArgumentException::class.java) { p.copy(maxPerEvent = 0) }
        assertTrue(p.describe().contains("block_ip_port_repeat_min_s=600 block_ip_port_repeat_max_s=7200"))
        assertThrows(IllegalArgumentException::class.java) { p.copy(ipPortRepeatMinMillis = p.ipPortRepeatMaxMillis) }
    }

    /**
     * Полевые отчёты 11–12.11.2026: «протокол узнан и оборван» — новый вывод ядра; «Авто» откладывает все входы профиля
     * на этой сети на срок вывода.
     */
    @Test
    fun protocolResetIsKnownAndDefersTheProfile() {
        val r = BlockCheckResult.parse(coreJson("de-1/trojan", BlockVerdict.PROTOCOL_RESET, listOf("de-1/trojan", "fi-1/trojan"),
            listOf("ok", "ok", "ok", "tls_error", "skipped", "reset")))
        assertEquals("block_protocol_reset", BlockVerdict.code(r.verdict))
        val vs = BlockVerdicts(p)
        vs.add(r, now = 0)
        assertEquals(setOf("de-1/trojan", "fi-1/trojan"), vs.avoid(now = 1))
        assertTrue(vs.avoid(now = p.verdictTtlMillis).isEmpty())
    }

    private fun result(key: String, verdict: String, affected: List<String> = listOf(key)) =
        BlockCheckResult.parse(coreJson(key, verdict, affected))

    /**
     * Полевой отчёт 11.11.2026: после удачного переключения — три «Не удалось понять…» о других входах подбора за
     * секунду. Один итог на отказ; «не определено» при подключении не показывается, во время подбора — откладывается.
     */
    @Test
    fun oneMessagePerFailureAndNoUndeterminedWhileConnected() {
        val n = BlockNotices(p)
        assertEquals(BlockShow.Show, n.decide(result("de-1/shadowtls", BlockVerdict.PROTOCOL_RESET), 1, BlockShowState.CONNECTED, "wifi", 0))
        assertTrue(n.decide(result("de-1/anytls", BlockVerdict.PROTOCOL_RESET), 1, BlockShowState.CONNECTED, "wifi", 1) is BlockShow.Hide)
        assertTrue(n.decide(result("de-1/trojan", BlockVerdict.ONE_NAME), 1, BlockShowState.CONNECTED, "wifi", 2) is BlockShow.Hide)
        // Следующий отказ — снова один итог.
        assertEquals(BlockShow.Show, n.decide(result("de-1/trojan", BlockVerdict.ONE_NAME), 2, BlockShowState.CONNECTED, "wifi", 3))
        // «Не определено»: подключено — нечего делать; VPN выключен — тоже; подбор идёт — отложить; отказ — показать.
        assertTrue(n.decide(result("a/1", BlockVerdict.UNDETERMINED), 3, BlockShowState.CONNECTED, "wifi", 4) is BlockShow.Hide)
        assertTrue(n.decide(result("a/1", BlockVerdict.UNDETERMINED), 3, BlockShowState.OFF, "wifi", 4) is BlockShow.Hide)
        assertTrue(n.decide(result("a/1", BlockVerdict.UNDETERMINED), 3, BlockShowState.BUSY, "wifi", 4) is BlockShow.Hold)
        assertEquals(BlockShow.Show, n.decide(result("a/1", BlockVerdict.UNDETERMINED), 3, BlockShowState.FAILED, "wifi", 5))
        // Отложенное показывается при отказе VPN, только если по отказу ещё ничего не показано.
        assertFalse(n.claim(3))
        assertTrue(n.claim(4))
        assertEquals(BlockShowState.CONNECTED, BlockShowState.of(VpnState.Checking(1, quiet = true)))
        assertEquals(BlockShowState.BUSY, BlockShowState.of(VpnState.Selecting))
        assertEquals(BlockShowState.FAILED, BlockShowState.of(VpnState.Failed("probe_all_failed", Action.RETRY)))
        assertEquals(BlockShowState.OFF, BlockShowState.of(VpnState.Disconnected))
    }

    /**
     * Полевой отчёт 12.11.2026: «Похоже, провайдер блокирует адрес сервера» после одного десятиминутного сбоя мобильной
     * сети. «IP или порт» видно, только если вывод повторился через 10 мин – 2 ч на сети того же типа.
     */
    @Test
    fun ipPortIsShownOnlyWhenItRepeats() {
        val n = BlockNotices(p)
        val min = p.ipPortRepeatMinMillis
        val first = n.decide(result("de-1/xhttp", BlockVerdict.IP_PORT, listOf("de-1/xhttp", "de-1/trojan")), 1, BlockShowState.BUSY, "mobile", 0)
        assertTrue(first is BlockShow.Hide)
        // Тот же вход раньше срока — ещё нет; на другой сети — тоже первый.
        assertTrue(n.decide(result("de-1/xhttp", BlockVerdict.IP_PORT), 2, BlockShowState.FAILED, "mobile", min - 1) is BlockShow.Hide)
        assertTrue(n.decide(result("de-1/xhttp", BlockVerdict.IP_PORT), 2, BlockShowState.FAILED, "wifi", min) is BlockShow.Hide)
        // Повтор (вход, которого касался первый вывод) после срока — показан.
        assertEquals(BlockShow.Show, n.decide(result("de-1/trojan", BlockVerdict.IP_PORT), 3, BlockShowState.FAILED, "mobile", min))
        // Первый вывод старше окна забыт: новый снова первый.
        val later = p.ipPortRepeatMaxMillis + 1
        assertTrue(n.decide(result("nl-1/xhttp", BlockVerdict.IP_PORT), 4, BlockShowState.FAILED, "mobile", 0).let { it is BlockShow.Hide })
        assertTrue(n.decide(result("nl-1/xhttp", BlockVerdict.IP_PORT), 5, BlockShowState.FAILED, "mobile", later) is BlockShow.Hide)
    }

    @Test
    fun coreResultIsParsedAndItsLineHasNoAddresses() {
        val r = BlockCheckResult.parse(coreJson("de-1/trojan", BlockVerdict.SNI_ZONE, listOf("de-1/trojan", "fi-1/trojan")))
        assertEquals(BlockVerdict.SNI_ZONE, r.verdict)
        assertEquals(6, r.checks.size)
        assertEquals(listOf("de-1/trojan", "fi-1/trojan"), r.affected)
        assertEquals(
            "block check de-1/trojan: verdict=sni_zone class=panel_tls neutral=not_needed dns=not_needed millis=900 affected=2 " +
                "checks=1:ok,2:reset,3:reset,4:tls_error,5:ok,6:skipped",
            r.line(),
        )
        assertEquals("block_sni_zone", BlockVerdict.code(r.verdict))
    }

    @Test
    fun unknownFormFromTheCoreIsAnError() {
        assertThrows(JSONException::class.java) { BlockCheckResult.parse(coreJson("a/b", "something_new")) }
        assertThrows(JSONException::class.java) {
            BlockCheckResult.parse(coreJson("a/b", BlockVerdict.IP_PORT, results = listOf("ok", "ok", "ok")))
        }
        assertThrows(JSONException::class.java) {
            BlockCheckResult.parse(coreJson("a/b", BlockVerdict.IP_PORT, results = listOf("ok", "ok", "ok", "ok", "ok", "weird")))
        }
    }

    @Test
    fun limiterKeepsOneSetPerEntryPerIntervalAndCapsEachFailure() {
        val l = BlockCheckLimiter(p)
        val a = l.admit(listOf("a/1", "b/1", "c/1", "d/1", "a/1"), now = 0)
        assertEquals(listOf("a/1", "b/1", "c/1"), a.run)
        assertEquals("max 3 per failure", a.skipped["d/1"])
        // Очередь полна (3): d ждёт, пока кончится набор.
        assertEquals("queue full (3)", l.admit(listOf("d/1"), now = 2).skipped["d/1"])
        // Пока идут — в очереди; новый отказ того же входа не ставит второй набор.
        assertEquals("already queued", l.admit(listOf("a/1"), now = 1).skipped["a/1"])
        l.done("a/1")
        assertTrue(l.admit(listOf("a/1"), now = 60_000).skipped.getValue("a/1").startsWith("checked 60 s ago"))
        l.done("b/1")
        assertEquals(listOf("d/1"), l.admit(listOf("d/1"), now = 3).run)
        // Через интервал — снова; смена сети — сразу.
        assertEquals(listOf("a/1"), l.admit(listOf("a/1"), now = p.perEntryIntervalMillis).run)
        l.done("a/1")
        l.networkChanged()
        assertEquals(listOf("a/1"), l.admit(listOf("a/1"), now = p.perEntryIntervalMillis + 1).run)
    }

    @Test
    fun verdictsAreFreshAndPerNetwork() {
        val vs = BlockVerdicts(p)
        vs.add(BlockCheckResult.parse(coreJson("de-1/trojan", BlockVerdict.IP_PORT, listOf("de-1/trojan", "de-1/xhttp"))), now = 0)
        vs.add(BlockCheckResult.parse(coreJson("fi-1/awg", BlockVerdict.UNDETERMINED)), now = 0)
        assertEquals(setOf("de-1/trojan", "de-1/xhttp"), vs.avoid(now = 1))
        assertEquals(BlockVerdict.UNDETERMINED, vs.of("fi-1/awg", now = 1)?.verdict)
        assertTrue(vs.avoid(now = p.verdictTtlMillis).isEmpty())
        assertNull(vs.of("de-1/trojan", now = p.verdictTtlMillis))
        vs.add(BlockCheckResult.parse(coreJson("de-1/trojan", BlockVerdict.ONE_NAME)), now = 10)
        vs.networkChanged()
        assertTrue(vs.avoid(now = 11).isEmpty())
    }

    /**
     * Правило «Авто» (docs/07, «Проверки блокировок»): при «IP или порт» сначала другая нода (или вход другого адреса),
     * при блокировке по имени — другой профиль; отложенный вариант не исключён.
     */
    @Test
    fun autoPrefersVariantsTheVerdictDoesNotTouch() {
        val trojan = v("de-1/trojan")
        val xhttp = v("de-1/xhttp", "vless_xhttp")
        val reality = v("de-1/reality", "vless_reality")
        val other = v("nl-1/trojan", country = "NL", city = "Amsterdam")
        val all = listOf(trojan, xhttp, reality, other)
        val probes = mapOf(
            xhttp.key to Probe(true, 50, null, 0),
            reality.key to Probe(true, 80, null, 0),
            other.key to Probe(true, 200, null, 0),
        )
        // Без выводов — рядом с отказавшим и быстрее: XHTTP той же ноды.
        assertEquals(xhttp, best(all, probes, near = trojan, exclude = setOf(trojan.key)))
        // «IP или порт»: отложены входы того же адреса и транспорта (xhttp, reality на том же IP) — другая нода.
        assertEquals(other, best(all, probes, near = trojan, exclude = setOf(trojan.key), avoid = setOf(trojan.key, xhttp.key, reality.key)))
        // «Зона по SNI»: отложены входы от панели в этой зоне — другой профиль (Reality) той же ноды.
        assertEquals(reality, best(all, probes, near = trojan, exclude = setOf(trojan.key), avoid = setOf(trojan.key, xhttp.key, other.key)))
        // Отложено всё, что отвечает, — подключаемся к лучшему из отложенных.
        assertEquals(xhttp, best(all, probes, near = trojan, exclude = setOf(trojan.key), avoid = all.map { it.key }.toSet()))
    }

    @Test
    fun candidatesAreTheFailedChosenOnesWithTheCurrentFirst() {
        val a = v("de-1/trojan")
        val b = v("de-1/xhttp")
        val c = v("nl-1/trojan").copy(choiceProtocol = false)
        val d = v("fi-1/trojan")
        val probes = mapOf(
            a.key to Probe(false, null, "probe_failed", 0),
            b.key to Probe(false, null, "probe_failed", 0),
            c.key to Probe(false, null, "probe_failed", 0),
            d.key to Probe(true, 10, null, 0),
        )
        assertEquals(listOf(b.key, a.key), blockCheckCandidates(listOf(a, b, c, d), probes, first = b.key))
        assertEquals(listOf(a.key, b.key), blockCheckCandidates(listOf(a, b, c, d), probes, first = d.key))
    }

    @Test
    fun networkTypesOfTheReport() {
        assertEquals("wifi", reportNetworkType("wifi"))
        assertEquals("mobile", reportNetworkType("cellular"))
        assertEquals("ethernet", reportNetworkType("ethernet"))
        assertEquals("other", reportNetworkType(null))
        assertEquals("other", reportNetworkType("bluetooth"))
    }

    @Test
    fun pendingReportsWaitForTheAcknowledgementAndSurviveARestart() {
        val f = MemoryFile()
        val q = PendingBlockReports(f, sink, max = 2)
        val r = BlockCheckResult.parse(coreJson("de-1/panel-trojan", BlockVerdict.NODE_LABEL))
        q.add(PendingBlockReport.of(r, v("de-1/trojan"), at = 5, networkType = "mobile", fallback = "vless_reality", id = "id-1"))
        q.add(PendingBlockReport.of(r, v("de-1/xhttp", "vless_xhttp"), at = 6, networkType = "wifi", fallback = "", id = "id-2"))
        val back = PendingBlockReports(f, sink, max = 2).list()
        assertEquals(listOf("id-1", "id-2"), back.map { it.reportId })
        assertEquals("trojan", back[0].endpointId)
        assertEquals("de-1", back[0].node)
        assertEquals("vless_reality", back[0].fallback)
        assertEquals(6, back[0].checks.size)
        // Адресов и имён в файле нет: только нода, вход, профиль и коды.
        assertFalse(f.text!!.contains("server_name"))
        q.add(PendingBlockReport.of(r, v("de-1/trojan"), at = 7, networkType = "wifi", fallback = "", id = "id-3"))
        assertEquals(listOf("id-2", "id-3"), q.list().map { it.reportId })
        assertTrue(log.any { it.first == "warn" && it.second.contains("id-1 dropped") })
        q.ack(listOf("id-2"))
        assertEquals(listOf("id-3"), PendingBlockReports(f, sink, max = 2).list().map { it.reportId })
    }

    @Test
    fun damagedOrUnsavedPendingReportsAreVisible() {
        PendingBlockReports(MemoryFile("{broken"), sink, max = 2)
        assertTrue(log.any { it.first == "error" && it.second.contains("damaged") })
        val q = PendingBlockReports(MemoryFile(failWrite = true), sink, max = 2)
        q.add(PendingBlockReport.of(BlockCheckResult.parse(coreJson("a/b", BlockVerdict.IP_PORT)), v("a/b"), 1, "wifi", "", "x"))
        assertTrue(log.any { it.first == "error" && it.second.contains("not saved") })
        assertEquals(1, q.list().size)
    }
}
