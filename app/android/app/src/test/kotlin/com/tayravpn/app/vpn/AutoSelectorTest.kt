package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Автомат подбора «Авто» (AutoSelector.kt) без сети: варианты и замеры — данные теста, время — своё. */
class AutoSelectorTest {
    private fun v(
        key: String,
        country: String = "DE",
        city: String = "Nuremberg",
        profile: String = "vless_reality",
        place: Boolean = true,
        protocol: Boolean = true,
        status: String = "",
    ) = Variant(key, key.substringBefore('/'), country, city, profile, profile, place, protocol, status)

    private fun ok(millis: Long) = Probe(true, millis, null, 0)
    private val down = Probe(false, null, "probe_failed", 0)

    private val auto = DeviceChoice("auto", "", "")

    // Место «Авто»: Нюрнберг (два протокола), Хельсинки (один); всё отмечено лентой.
    private val de1 = v("de-1/reality")
    private val de2 = v("de-1/hy2", profile = "hysteria2")
    private val fi1 = v("fi-1/reality", country = "FI", city = "Helsinki")
    private val all = listOf(de1, de2, fi1)

    @Test
    fun firstRunTakesTheFastestWorking() {
        val probes = mapOf(de1.key to ok(300), de2.key to ok(120), fi1.key to ok(80))
        assertEquals(fi1, best(all, probes, near = null))
        // Не проверенный и не ответивший не предлагаются.
        assertEquals(de1, best(all, mapOf(de1.key to ok(300), de2.key to down), near = null))
        assertNull(best(all, emptyMap(), near = null))
    }

    @Test
    fun equalProbesKeepTheFeedOrder() {
        val probes = mapOf(de1.key to ok(100), de2.key to ok(100), fi1.key to ok(100))
        assertEquals(de1, best(all, probes, near = null))
    }

    @Test
    fun failureSwitchesToAnotherProtocolOfTheSamePlaceFirst() {
        // Hysteria2 в Нюрнберге отказала: VLESS Reality там же — раньше, чем более быстрый Хельсинки.
        val probes = mapOf(de1.key to ok(250), de2.key to down, fi1.key to ok(60))
        assertEquals(de1, best(all, probes, near = de2, exclude = setOf(de2.key)))
        // В месте ничего не работает, место «Авто» — другое место.
        val placeDown = mapOf(de1.key to down, de2.key to down, fi1.key to ok(60))
        assertEquals(fi1, best(all, placeDown, near = de2, exclude = setOf(de2.key)))
    }

    @Test
    fun chosenPlaceNeverLeavesTheCountry() {
        // Выбран Нюрнберг: лента отмечает только его ноды (choice_place), ноды «Авто» — без отметки.
        val fiAuto = fi1.copy(choicePlace = false)
        val variants = listOf(de1, de2, fiAuto)
        val probes = mapOf(de1.key to down, de2.key to down, fiAuto.key to ok(40))
        assertNull(best(variants, probes, near = de2, exclude = setOf(de2.key)))
        val placeChoice = DeviceChoice("auto", "DE", "Nuremberg")
        assertEquals(SelectFailure(AutoCodes.PLACE_NOT_RESPONDING, Action.PICK_PLACE_AUTO), noWorkingFailure(placeChoice))
        // Полный замер — только место: панель протоколов показывает его варианты.
        assertEquals(listOf(de1, de2), probeSet(variants))
    }

    @Test
    fun pinnedProtocolIsNotSwitched() {
        val pinned = DeviceChoice("hysteria2", "", "")
        val params = AutoParams.DEFAULT
        assertEquals(CheckDecision.Retry(1), afterFailedCheck(1, params, pinned))
        assertEquals(
            CheckDecision.Fail(SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL)),
            afterFailedCheck(params.failsBeforeSwitch, params, pinned),
        )
        assertEquals(CheckDecision.Select, afterFailedCheck(params.failsBeforeSwitch, params, auto))
        // Под выбранным протоколом лента отмечает только его входы: подключаться к другим нельзя.
        val variants = listOf(de1.copy(choiceProtocol = false), de2, fi1.copy(choiceProtocol = false))
        assertEquals(listOf(de2), allowed(variants))
    }

    @Test
    fun manualProtocolIsItsOwnReason() {
        assertEquals(SwitchReason.CONNECT_MANUAL, connectReason(DeviceChoice("shadowsocks", "", "")))
        assertEquals(SwitchReason.CONNECT_FASTEST, connectReason(auto))
    }

    /**
     * Случай (б) полевого отчёта 26.10.2026: туннель работает на ленте с закреплённым протоколом, а у службы уже есть
     * лента с «Авто» (настройку сменили во время проверки) — отказ protocol_not_responding был бы ошибкой.
     */
    @Test
    fun newerAutoFeedIsNotAPinnedFailure() {
        val pinned = DeviceChoice("shadowsocks", "", "")
        val params = AutoParams.DEFAULT
        assertEquals(CheckDecision.ApplyNewerFeed, afterFailedCheck(params.failsBeforeSwitch, params, pinned, latest = auto))
        assertEquals(
            CheckDecision.Fail(SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL)),
            afterFailedCheck(params.failsBeforeSwitch, params, pinned, latest = pinned),
        )
        // До порога — повтор, лента не важна; «Авто» в туннеле — обычный подбор.
        assertEquals(CheckDecision.Retry(1), afterFailedCheck(1, params, pinned, latest = auto))
        assertEquals(CheckDecision.Select, afterFailedCheck(params.failsBeforeSwitch, params, auto, latest = pinned))
        assertFalse(newerFeedIsAuto(pinned, null))
        assertFalse(newerFeedIsAuto(auto, auto))
    }

    /** Сценарий Wi-Fi → нет сети → LTE: проверки переподключения — с паузами и не в счёт отказов проверок. */
    @Test
    fun reconnectChecksBeforeAProtocolFailure() {
        val p = ReconnectParams.DEFAULT
        val pinned = DeviceChoice("shadowsocks", "", "")
        assertEquals(ReconnectDecision.ProbeAgain(2, p.probeIntervalMillis), afterReconnectProbe(1, false, p, pinned))
        assertEquals(ReconnectDecision.ProbeAgain(3, p.probeIntervalMillis), afterReconnectProbe(2, false, p, pinned))
        assertEquals(ReconnectDecision.Restored, afterReconnectProbe(3, true, p, pinned))
        assertEquals(
            ReconnectDecision.Fail(SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL)),
            afterReconnectProbe(p.probeAttempts, false, p, pinned),
        )
        assertEquals(ReconnectDecision.Select, afterReconnectProbe(p.probeAttempts, false, p, auto))
        assertEquals(ReconnectDecision.ApplyNewerFeed, afterReconnectProbe(p.probeAttempts, false, p, pinned, latest = auto))
        assertEquals("reconnect_network_wait_s=900 reconnect_probe_attempts=3 reconnect_probe_interval_s=5", p.describe())
        // Проверки переподключения счёт неудач SwitchGuard не трогают: порог fails_before_switch — только для обычных.
        val guard = SwitchGuard(AutoParams.DEFAULT)
        guard.reset("fi1-1/shadowtls")
        guard.failed()
        guard.passed()
        assertEquals(0, guard.failsInRow)
    }

    @Test
    fun noWorkingVariantFailures() {
        assertEquals(SelectFailure(AutoCodes.NO_WORKING_ENDPOINT, Action.RETRY), noWorkingFailure(auto))
        assertEquals(Action.PICK_PROTOCOL, noWorkingFailure(DeviceChoice("trojan", "DE", "")).action)
    }

    @Test
    fun lastWorkingIsTriedFirst() {
        val plan = connectPlan(all, lastWorking = fi1.key)!!
        assertEquals(fi1, plan.start)
        assertEquals(fi1, plan.tryFirst)
        // Последнего рабочего нет в ленте или он больше не под выбором — первый разрешённый, без «сначала его».
        val noLast = connectPlan(all, lastWorking = "gone/x")!!
        assertEquals(de1, noLast.start)
        assertNull(noLast.tryFirst)
        assertNull(connectPlan(all, lastWorking = null)!!.tryFirst)
        val pinned = listOf(de1, de2, fi1.copy(choiceProtocol = false))
        assertNull(connectPlan(pinned, lastWorking = fi1.key)!!.tryFirst)
    }

    @Test
    fun nothingAllowedGivesACodeAndAnAction() {
        assertNull(connectPlan(listOf(de1.copy(status = "engine_not_built")), null))
        // Вход выбора не запускается этой сборкой — его код и действие.
        assertEquals(
            SelectFailure("engine_not_built", Action.UPDATE_APP),
            noneAllowedFailure(listOf(de1.copy(status = "engine_not_built")), auto),
        )
        // Входов выбора нет совсем.
        val none = listOf(de1.copy(choiceProtocol = false))
        assertEquals(SelectFailure(AutoCodes.NO_USABLE_ENDPOINT, Action.PICK_PROTOCOL), noneAllowedFailure(none, DeviceChoice("tuic", "", "")))
        assertEquals(SelectFailure(AutoCodes.NO_USABLE_ENDPOINT, Action.PICK_PLACE_AUTO), noneAllowedFailure(none, DeviceChoice("auto", "DE", "")))
    }

    @Test
    fun thresholdProtectsFromASingleLostProbe() {
        val params = AutoParams.DEFAULT
        val g = SwitchGuard(params)
        g.reset(de1.key)
        assertEquals(CheckDecision.Retry(1), afterFailedCheck(g.failed(), params, auto))
        g.passed()
        assertEquals(CheckDecision.Retry(1), afterFailedCheck(g.failed(), params, auto))
        assertEquals(CheckDecision.Select, afterFailedCheck(g.failed(), params, auto))
    }

    /** Протокол остановили на ноде: время от последней удачной проверки до перехода — не больше N с (критерий Ф1-4). */
    @Test
    fun switchHappensWithinTheBound() {
        val params = AutoParams.DEFAULT
        val g = SwitchGuard(params)
        g.reset(de2.key)
        var t = 0L
        var decision: CheckDecision
        // Проверка — через интервал после удачной, затем повторы через checkRetry, пока не порог.
        t += params.checkIntervalMillis
        while (true) {
            decision = afterFailedCheck(g.failed(), params, auto)
            if (decision !is CheckDecision.Retry) break
            t += params.checkRetryMillis
        }
        assertEquals(CheckDecision.Select, decision)
        // Плюс полный замер: варианты по probeParallel, каждый не дольше срока замера (3 варианта — один круг).
        t += 10_000
        assertTrue("switch after $t ms", t <= 90_000)
    }

    @Test
    fun returnToPrimaryWaitsForThePauseAndBacksOffWhenItFlaps() {
        val params = AutoParams.DEFAULT
        val g = SwitchGuard(params)
        g.reset(de2.key)
        assertFalse(g.returnDue(1_000_000))
        g.switchedAway(fromPrimary = true, now = 0)
        assertTrue(g.away)
        assertFalse(g.returnDue(params.returnPauseMillis - 1))
        assertTrue(g.returnDue(params.returnPauseMillis))
        // Основной не ответил — следующая проверка через паузу от этой.
        g.returnCheckFailed(params.returnPauseMillis)
        assertFalse(g.returnDue(params.returnPauseMillis * 2 - 1))
        assertTrue(g.returnDue(params.returnPauseMillis * 2))
        // Вернулись; основной отказал раньше паузы — пауза удваивается.
        val back = params.returnPauseMillis * 2
        g.returned(back)
        assertFalse(g.away)
        g.switchedAway(fromPrimary = true, now = back + 60_000)
        assertEquals(params.returnPauseMillis * 2, g.returnPauseMillis)
        // И так до предела.
        repeat(10) {
            g.returned(0)
            g.switchedAway(fromPrimary = true, now = 1)
        }
        assertEquals(params.returnPauseMaxMillis, g.returnPauseMillis)
        // Основной ровно работал дольше паузы — снова исходная.
        g.returned(0)
        g.switchedAway(fromPrimary = true, now = params.returnPauseMaxMillis + 1)
        assertEquals(params.returnPauseMillis, g.returnPauseMillis)
        // Новый основной (выбор пользователя) — всё сначала.
        g.reset(fi1.key)
        assertEquals(fi1.key, g.primary)
        assertFalse(g.away)
        assertEquals(0, g.failsInRow)
    }

    @Test
    fun switchingBetweenFallbacksKeepsThePauseFromTheFirstSwitch() {
        val params = AutoParams.DEFAULT
        val g = SwitchGuard(params)
        g.reset(de2.key)
        g.switchedAway(fromPrimary = true, now = 0)
        // Запасной тоже отказал — пауза до возврата считается от ухода с основного.
        g.switchedAway(fromPrimary = false, now = 300_000)
        assertTrue(g.returnDue(params.returnPauseMillis))
    }

    @Test
    fun paramsAreExplicitAndValidated() {
        val d = AutoParams.DEFAULT.describe()
        assertTrue(d, d.contains("check_interval_s=60") && d.contains("fails_before_switch=2") && d.contains("return_pause_s=600"))
        try {
            AutoParams.DEFAULT.copy(failsBeforeSwitch = 0)
            throw AssertionError("failsBeforeSwitch=0 accepted")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("failsBeforeSwitch"))
        }
    }

    @Test
    fun cityFallsBackToEnglish() {
        val x = de1.copy(cityLocal = mapOf("ru" to "Нюрнберг", "de" to ""))
        assertEquals("Нюрнберг", x.cityFor("ru"))
        assertEquals("Nuremberg", x.cityFor("de"))
        assertEquals("Nuremberg", x.cityFor("fr"))
    }

    // ---------- «Самый быстрый» (полевой отчёт 0.1.5: «Авто» всё время на VLESS XHTTP) ----------

    private val p = AutoParams.DEFAULT
    private val min = 60_000L
    private val xhttp = v("fi-1/xhttp", country = "FI", city = "Helsinki", profile = "vless_xhttp")
    private val st = v("fi-1/shadowtls", country = "FI", city = "Helsinki", profile = "shadowsocks_shadowtls")
    private val fast = listOf(xhttp, st, de1)

    private fun record(at: Long, millis: Map<String, Long>, failed: Set<String> = emptySet(), network: String = "101", fp: String = "fp") =
        FullProbeRecord(at, network, fp, millis, failed)

    @Test
    fun noticeablyFasterNeedsBothTheGainAndTheRatio() {
        assertTrue(noticeablyFaster(853, 300, p))
        // Разница в 30 мс у быстрых — шум, хотя в 1,75 раза.
        assertFalse(noticeablyFaster(70, 40, p))
        // 150 мс у медленных — меньше чем в 1,5 раза.
        assertFalse(noticeablyFaster(1000, 850, p))
        assertTrue(noticeablyFaster(450, 300, p))
        assertFalse(noticeablyFaster(449, 300, p))
    }

    @Test
    fun aFreshFullProbeOnTheSameNetworkStartsWithTheNoticeablyFaster() {
        val now = 100 * min
        val r = record(now - 10 * min, mapOf(xhttp.key to 853, st.key to 263, de1.key to 410))
        val d = startByFreshProbe(fast, xhttp.key, r, now, "101", "fp", p)
        assertEquals(st, d.start)
        assertTrue(d.why, d.why.contains("noticeably faster than the last working fi-1/xhttp (853 ms)"))
        // Последний работавший не ответил в свежем замере — начать с лучшего.
        val gone = record(now - min, mapOf(st.key to 263), failed = setOf(xhttp.key))
        assertEquals(st, startByFreshProbe(fast, xhttp.key, gone, now, "101", "fp", p).start)
    }

    @Test
    fun withoutAFreshProbeOfThisNetworkTheLastWorkingStaysFirst() {
        val now = 100 * min
        val m = mapOf(xhttp.key to 853L, st.key to 263L)
        // Старый замер (31 мин), другая сеть, другая лента, замера нет — обычный порядок, причина видна.
        val old = startByFreshProbe(fast, xhttp.key, record(now - 31 * min, m), now, "101", "fp", p)
        assertNull(old.start)
        assertTrue(old.why, old.why.contains("31 min old (fresh: 30 min)"))
        assertNull(startByFreshProbe(fast, xhttp.key, record(now - min, m, network = "102"), now, "101", "fp", p).start)
        assertNull(startByFreshProbe(fast, xhttp.key, record(now - min, m), now, null, "fp", p).start)
        assertNull(startByFreshProbe(fast, xhttp.key, record(now - min, m, fp = "old"), now, "101", "fp", p).start)
        assertNull(startByFreshProbe(fast, xhttp.key, null, now, "101", "fp", p).start)
        // Разница не заметная — остаёмся.
        val close = startByFreshProbe(fast, xhttp.key, record(now - min, mapOf(xhttp.key to 320L, st.key to 263L)), now, "101", "fp", p)
        assertNull(close.start)
        assertTrue(close.why, close.why.contains("not noticeably faster"))
        // Последний работавший и был самым быстрым.
        assertNull(startByFreshProbe(fast, st.key, record(now - min, m), now, "101", "fp", p).start)
    }

    @Test
    fun aPinnedProtocolIsNeverLeftByTheFastestRule() {
        // Выбран VLESS XHTTP: лента отмечает только его входы, более быстрый ShadowTLS не под выбором.
        val pinned = listOf(xhttp, st.copy(choiceProtocol = false), de1.copy(choiceProtocol = false))
        val now = 100 * min
        val d = startByFreshProbe(pinned, xhttp.key, record(now - min, mapOf(xhttp.key to 853, st.key to 263)), now, "101", "fp", p)
        assertNull(d.start)
    }

    @Test
    fun afterTheFullProbeTheFasterIsNotedForTheNextConnect() {
        val probes = mapOf(xhttp.key to ok(853), st.key to ok(263), de1.key to ok(410))
        val d = fasterAfterFullProbe(fast, probes, xhttp.key, p)
        assertEquals(st, d.faster)
        assertTrue(d.why, d.why.contains("interrupt_exist_connections=true") && d.why.contains("the next connect starts with it"))
        assertNull(fasterAfterFullProbe(fast, probes, st.key, p).faster)
        assertNull(fasterAfterFullProbe(fast, mapOf(xhttp.key to ok(320), st.key to ok(263)), xhttp.key, p).faster)
        assertNull(fasterAfterFullProbe(fast, mapOf(xhttp.key to down, st.key to ok(263)), xhttp.key, p).faster)
    }

    @Test
    fun theSummaryListsTheFastestAndTheCurrent() {
        val others = (1..6).map { v("n$it/reality", country = "NL", city = "Amsterdam") }
        val probes = others.mapIndexed { i, x -> x.key to ok(100L + i * 10) }.toMap() + mapOf(xhttp.key to ok(853), st.key to down)
        val keys = probes.keys
        val line = probeSummary(others + fast, probes, keys, xhttp.key, 5)
        assertEquals("fastest: n1/reality 100 ms, n2/reality 110 ms, n3/reality 120 ms, n4/reality 130 ms, n5/reality 140 ms; " +
            "current fi-1/xhttp 853 ms", line)
        // Не под выбором — с пометкой.
        assertTrue(probeSummary(listOf(xhttp.copy(choiceProtocol = false)), mapOf(xhttp.key to ok(1)), listOf(xhttp.key), null, 5)
            .contains("fi-1/xhttp 1 ms (not chosen)"))
    }

    @Test
    fun theFullProbeRecordSurvivesARestart() {
        val f = object : TextFile {
            var text: String? = null
            override fun read(): String? = text
            override fun write(text: String) {
                this.text = text
            }

            override fun delete(): Boolean {
                text = null
                return true
            }
        }
        val logs = mutableListOf<String>()
        val r = FullProbeRecord.of(5, "101", "fp", listOf(xhttp.key, st.key, de1.key), mapOf(xhttp.key to ok(853), st.key to down))
        assertEquals(mapOf(xhttp.key to 853L), r.millis)
        assertEquals(setOf(st.key), r.failed)
        FullProbeStore(f) { _, m -> logs += m }.save(r)
        assertEquals(r, FullProbeStore(f) { _, m -> logs += m }.last())
        f.text = "{broken"
        assertNull(FullProbeStore(f) { _, m -> logs += m }.last())
        assertTrue(logs.any { it.contains("last full probe is damaged") })
    }

    @Test
    fun autoDefaultsNameEveryThreshold() {
        val d = AutoParams.DEFAULT.describe()
        for (
            k in listOf(
                "fresh_probe_min=30", "faster_gain_ms=150", "faster_ratio=1.5", "probe_summary_top=5", "probe_level1_nodes=4",
                "probe_level2_nodes=2", "probe_budget=12", "probe_spread_max_s=10",
            )
        ) {
            assertTrue(d, d.contains(k))
        }
    }

    // ---------- Бюджет замеров (BudgetedProbe, PanelProbe, selectSpreadMillis) ----------

    private val protocols = listOf("vless_reality", "vless_xhttp", "hysteria2", "tuic", "shadowtls")

    /** [nodes] нод × 5 протоколов, в порядке ленты; нода nN — в своём городе. */
    private fun grid(nodes: Int): List<Variant> = (1..nodes).flatMap { n ->
        protocols.map { pr -> v("n$n/$pr", country = "C$n", city = "City$n", profile = pr) }
    }

    /** Замер [run] волнами, как служба: итог каждого входа — [answer]; ответ — волны и все замеры. */
    private fun drive(run: ProbeRun, answer: (Variant) -> Probe): Pair<List<ProbeWave>, Map<String, Probe>> {
        val probes = mutableMapOf<String, Probe>()
        val waves = mutableListOf<ProbeWave>()
        while (true) {
            val w = run.next(probes) ?: break
            waves += w
            for (x in w.variants) probes[x.key] = answer(x)
        }
        return waves to probes
    }

    @Test
    fun fortyNodesStayInTheBudget() {
        val all = grid(40)
        val run = BudgetedProbe(probeSet(all), p, lastProfile = "hysteria2")
        val (waves, probes) = drive(run) { ok(100L + it.node.removePrefix("n").toLong()) }
        // 200 кандидатов, замеров — не больше бюджета 12: уровень 1 — 4 ноды по одному входу, уровень 2 — 2 лучшие × 4.
        assertEquals(200, run.total)
        assertTrue(run.probed.size <= p.probeBudget)
        assertEquals(12, run.probed.size)
        assertEquals(188, run.skipped())
        assertEquals(listOf("n1/hysteria2", "n2/hysteria2", "n3/hysteria2", "n4/hysteria2"), waves[0].variants.map { it.key })
        assertEquals(2, waves.size)
        assertEquals(setOf("n1", "n2"), waves[1].variants.map { it.node }.toSet())
        assertEquals(8, waves[1].variants.size)
        assertEquals(probes.keys, run.probed.toSet())
        val line = run.summary(probes)
        assertTrue(line, line.startsWith("full probe: level 1: 4 of 40 node(s) in 1 portion(s), 4 answered"))
        assertTrue(line, line.contains("; level 2: n1, n2: 8 endpoint(s), 8 answered; skipped by budget: 188"))
        // Без адресов: только ключи и имена нод.
        assertFalse(line.contains("."))
    }

    @Test
    fun theNextPortionWhenTheFirstDoesNotAnswer() {
        val all = grid(40)
        val run = BudgetedProbe(probeSet(all), p, lastProfile = "vless_reality")
        // Первые 4 ноды не отвечают совсем, у остальных VLESS Reality блокируется в этой сети.
        val (waves, probes) = drive(run) { x ->
            val n = x.node.removePrefix("n").toInt()
            if (n <= 4 || x.profile == "vless_reality") down else ok(50L + n)
        }
        assertEquals(listOf("n1", "n2", "n3", "n4"), waves[0].variants.map { it.node })
        assertNull(waves[0].note)
        // Следующая порция — следующие ноды, с записью в журнал и другим протоколом (VLESS Reality не ответил нигде).
        assertEquals(listOf("n5", "n6", "n7", "n8"), waves[1].variants.map { it.node })
        assertTrue(waves[1].note!!, waves[1].note!!.contains("none of the 4 level 1 node(s) answered"))
        assertTrue(waves[1].variants.none { it.profile == "vless_reality" })
        // Уровень 2 — остаток бюджета у лучших нод второй порции.
        assertEquals(p.probeBudget, run.probed.size)
        assertEquals(setOf("n5"), waves[2].variants.map { it.node }.toSet())
        val b = best(all, run.results(probes), near = null)
        assertEquals("n5", b?.node)
        assertTrue(run.summary(probes), run.summary(probes).contains("level 1: 8 of 40 node(s) in 2 portion(s)"))
    }

    @Test
    fun nothingAnswersWithinTheBudget() {
        val run = BudgetedProbe(probeSet(grid(40)), p, lastProfile = "vless_reality")
        val (_, probes) = drive(run) { down }
        assertEquals(p.probeBudget, run.probed.size)
        assertNull(best(grid(40), run.results(probes), near = null))
        assertTrue(run.summary(probes), run.summary(probes).contains("level 2: none (budget spent, none answered)"))
    }

    @Test
    fun theBestNodeAndProtocolAreChosen() {
        val all = grid(10)
        // Без протокола этой сети — первый протокол ноды по порядку ленты.
        val run = BudgetedProbe(probeSet(all), p)
        val times = mapOf("n3" to 90L, "n2" to 140L, "n1" to 300L, "n4" to 400L)
        val (waves, probes) = drive(run) { x ->
            val base = times[x.node] ?: 999L
            // У n3 TUIC быстрее всех — его выбирает подбор.
            if (x.key == "n3/tuic") ok(40) else ok(base)
        }
        assertTrue(waves[0].variants.all { it.profile == "vless_reality" })
        assertEquals(setOf("n3", "n2"), waves[1].variants.map { it.node }.toSet())
        assertEquals("n3/tuic", best(all, run.results(probes), near = null)?.key)
        // Не замеренные бюджетом входы (n10) не предлагаются, даже если когда-то отвечали.
        val stale = probes + ("n10/tuic" to ok(5))
        assertEquals("n3/tuic", best(all, run.results(stale), near = null)?.key)
    }

    @Test
    fun theFailedNodeAndItsPlaceGoFirstWithAnotherProtocol() {
        val all = grid(40)
        val from = all.first { it.key == "n7/hysteria2" }
        val run = BudgetedProbe(probeSet(all).filter { it.key != from.key }, p, near = from, lastProfile = "hysteria2")
        val w = run.next(emptyMap())!!
        // Нода отказавшего — первой, другим протоколом (тот же исключён); остальные — протоколом этой сети.
        assertEquals("n7/vless_reality", w.variants[0].key)
        assertEquals(listOf("n1/hysteria2", "n2/hysteria2", "n3/hysteria2"), w.variants.drop(1).map { it.key })
    }

    @Test
    fun theCurrentIsAlwaysMeasuredInTheBudget() {
        val all = grid(40)
        val cur = all.first { it.key == "n9/vless_xhttp" }
        val run = BudgetedProbe(probeSet(all), p, near = cur, lastProfile = "hysteria2", must = cur.key)
        val (_, probes) = drive(run) { x -> if (x.key == cur.key) ok(853) else if (x.key == "n1/tuic") ok(263) else ok(500) }
        assertTrue(cur.key in run.probed)
        assertTrue(run.probed.size <= p.probeBudget)
        // «Самый быстрый» после полного замера — по замерам этого замера, текущий — в них.
        assertEquals("n1/tuic", fasterAfterFullProbe(all, run.results(probes), cur.key, p).faster?.key)
    }

    @Test
    fun aPinnedProtocolIsProbedOnLevelOne() {
        val pinned = grid(40).map { it.copy(choiceProtocol = it.profile == "tuic") }
        val run = BudgetedProbe(probeSet(pinned), p, lastProfile = "hysteria2")
        val w = run.next(emptyMap())!!
        assertTrue(w.variants.all { it.profile == "tuic" })
        val (_, probes) = drive(BudgetedProbe(probeSet(pinned), p, lastProfile = "hysteria2")) { ok(100) }
        assertEquals("tuic", best(pinned, probes, near = null)?.profile)
    }

    @Test
    fun aChosenPlaceIsProbedWhole() {
        // Выбран город с двумя нодами: 10 входов — все в бюджете, как раньше.
        val place = grid(40).map { it.copy(choicePlace = it.node == "n1" || it.node == "n2") }
        val run = BudgetedProbe(probeSet(place), p, lastProfile = "hysteria2")
        drive(run) { ok(100) }
        assertEquals(10, run.probed.size)
        assertEquals(0, run.skipped())
    }

    @Test
    fun thePanelProbesOneEndpointPerProtocol() {
        val all = grid(40).filter { it.node != "n2" || it.profile != "tuic" } + v("n2/wg", country = "C2", city = "City2", profile = "wireguard")
        val cur = all.first { it.key == "n2/hysteria2" }
        val run = PanelProbe(probeSet(all), cur, p)
        val (waves, probes) = drive(run) { ok(100) }
        assertEquals(1, waves.size)
        // По входу на протокол: у текущей ноды, чего нет у неё (TUIC) — у первой по ленте.
        assertEquals(6, run.probed.size)
        assertEquals(setOf("n2"), waves[0].variants.filter { it.profile != "tuic" }.map { it.node }.toSet())
        assertEquals("n1/tuic", waves[0].variants.first { it.profile == "tuic" }.key)
        assertTrue(run.summary(probes), run.summary(probes).contains("skipped by budget: ${run.total - 6}"))
    }

    @Test
    fun theSpreadIsOnlyForAutomaticProbes() {
        val r = kotlin.random.Random(7)
        val auto = List(50) { selectSpreadMillis(SwitchReason.CHECK_FAILED, p, r) } +
            List(50) { selectSpreadMillis(SwitchReason.FEED_CHANGED, p, r) }
        assertTrue(auto.all { it in 0..p.probeSpreadMaxMillis })
        // Разброс, а не одно значение.
        assertTrue(auto.toSet().size > 10)
        for (reason in listOf(SwitchReason.CHOICE_CHANGED, SwitchReason.CONNECT_FASTEST, SwitchReason.USER_REVERT)) {
            assertEquals(0L, selectSpreadMillis(reason, p, r))
        }
        assertEquals(0L, selectSpreadMillis(SwitchReason.CHECK_FAILED, p.copy(probeSpreadMaxMillis = 0), r))
    }

    @Test
    fun aFreshProbeOfThisNetworkIsReusedAtConnect() {
        val now = 100 * min
        val m = mapOf(xhttp.key to 853L, st.key to 263L)
        val reuse = reuseFreshProbe(record(now - min, m), now, "101", "fp", xhttp.key, p)
        assertTrue(reuse.why, reuse.reuse)
        assertTrue(reuse.why, reuse.why.contains("reusing it, no new full probe"))
        assertFalse(reuseFreshProbe(record(now - min, m), now, "102", "fp", xhttp.key, p).reuse)
        assertFalse(reuseFreshProbe(record(now - min, m, fp = "old"), now, "101", "fp", xhttp.key, p).reuse)
        assertFalse(reuseFreshProbe(record(now - 31 * min, m), now, "101", "fp", xhttp.key, p).reuse)
        assertFalse(reuseFreshProbe(null, now, "101", "fp", xhttp.key, p).reuse)
        // Подключённый в нём не ответил или не замерен — полный замер нужен.
        assertFalse(reuseFreshProbe(record(now - min, mapOf(st.key to 263L)), now, "101", "fp", xhttp.key, p).reuse)
    }

    @Test
    fun aLastWorkingNotProbedInTheBudgetIsNotTakenForFailed() {
        val now = 100 * min
        val d = startByFreshProbe(fast, xhttp.key, record(now - min, mapOf(st.key to 263L)), now, "101", "fp", p)
        assertNull(d.start)
        assertTrue(d.why, d.why.contains("was not probed"))
    }

    @Test
    fun theNetworkProtocolSurvivesARestart() {
        val f = object : TextFile {
            var text: String? = null
            override fun read(): String? = text
            override fun write(text: String) {
                this.text = text
            }

            override fun delete(): Boolean {
                text = null
                return true
            }
        }
        val logs = mutableListOf<String>()
        NetworkProfileStore(f) { _, m -> logs += m }.save(NetworkProfile("101", "hysteria2", 5))
        assertEquals("hysteria2", NetworkProfileStore(f) { _, m -> logs += m }.profileFor("101"))
        assertNull(NetworkProfileStore(f) { _, m -> logs += m }.profileFor("102"))
        assertNull(NetworkProfileStore(f) { _, m -> logs += m }.profileFor(null))
        f.text = "{broken"
        assertNull(NetworkProfileStore(f) { _, m -> logs += m }.profileFor("101"))
        assertTrue(logs.any { it.contains("last working protocol of the network is damaged") })
    }
}
