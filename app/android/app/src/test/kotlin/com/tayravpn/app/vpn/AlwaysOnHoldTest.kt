package com.tayravpn.app.vpn

import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AlwaysOnHoldTest {
    private val on = AlwaysOnState(alwaysOn = true, lockdown = false)
    private val lockdown = AlwaysOnState(alwaysOn = true, lockdown = true)
    private val off = AlwaysOnState(alwaysOn = false, lockdown = false)
    private val unknown = AlwaysOnState(alwaysOn = null, lockdown = false)

    @Test
    fun pauseHoldsTheInterfaceOnlyUnderAlwaysOnWithTheSettingOn() {
        // Постоянная VPN и «Пауза вместо отключения»: интерфейс остаётся, трафик напрямую.
        assertEquals(HoldPlan(HoldReason.PAUSE, HoldMode.DIRECT), holdDecision(on, HoldReason.PAUSE, pauseOn = true, appBlocking = false).plan)
        // С «Блокировать соединения без VPN» пауза блокирует, а не пускает напрямую.
        assertEquals(HoldPlan(HoldReason.PAUSE, HoldMode.BLOCKED), holdDecision(lockdown, HoldReason.PAUSE, pauseOn = true, appBlocking = false).plan)
        // Настройка выключена — отключение полное, причина в журнале.
        val d = holdDecision(on, HoldReason.PAUSE, pauseOn = false, appBlocking = false)
        assertNull(d.plan)
        assertTrue(d.why.contains("always_on_pause=false"))
        // Постоянная VPN выключена или неизвестна — держать нечего.
        assertNull(holdDecision(off, HoldReason.PAUSE, pauseOn = true, appBlocking = false).plan)
        assertNull(holdDecision(unknown, HoldReason.PAUSE, pauseOn = true, appBlocking = false).plan)
        assertTrue(holdDecision(unknown, HoldReason.PAUSE, pauseOn = true, appBlocking = false).why.contains("did not tell"))
    }

    @Test
    fun appBlockingKeepsTheInterfaceItself() {
        val d = holdDecision(on, HoldReason.PAUSE, pauseOn = true, appBlocking = true)
        assertNull(d.plan)
        assertTrue(d.why.contains("app blocking"))
        assertNull(holdDecision(lockdown, HoldReason.CONNECTING, pauseOn = true, appBlocking = true).plan)
    }

    @Test
    fun connectingHoldsRegardlessOfThePauseSetting() {
        // Подключение — не пауза: настройка на него не влияет (трафик и так шёл бы мимо, пока туннеля нет).
        assertEquals(HoldPlan(HoldReason.CONNECTING, HoldMode.DIRECT), holdDecision(on, HoldReason.CONNECTING, pauseOn = false, appBlocking = false).plan)
        assertEquals(HoldPlan(HoldReason.CONNECTING, HoldMode.BLOCKED), holdDecision(lockdown, HoldReason.CONNECTING, pauseOn = false, appBlocking = false).plan)
        assertNull(holdDecision(off, HoldReason.CONNECTING, pauseOn = true, appBlocking = false).plan)
    }

    @Test
    fun gapLineSaysWhatAndroidDoes() {
        assertNull(alwaysOnGapLine(off, "disconnected by interface"))
        val direct = alwaysOnGapLine(on, "the connection failed: no_working_endpoint")!!
        assertTrue(direct.startsWith("always-on vpn left without a vpn interface (the connection failed: no_working_endpoint)"))
        assertTrue(direct.endsWith("apps go to the internet directly"))
        assertTrue(alwaysOnGapLine(lockdown, "vpn revoked by the system")!!.endsWith("connections are blocked until the vpn connects"))
        assertTrue(alwaysOnGapLine(unknown, "the vpn service ends")!!.contains("state is unknown"))
    }

    @Test
    fun directHoldRoutesNothingAndKeepsBothFamilies() {
        val d = holdTunSpec(HoldMode.DIRECT, "com.tayravpn.app")
        // Обе семьи адресов (без IPv6 Android закрыл бы IPv6), маршруты — только своя подсеть, DNS нет, приложения — все.
        assertEquals(listOf("172.19.0.5" to 30, "fdfe:dcba:9876::5" to 126), d.addresses)
        assertTrue(d.routes.none { it.second == 0 })
        assertNull(d.dns)
        assertTrue(d.disallowed.isEmpty())
        // Адреса не те, что у блокирующего TUN (172.19.0.1): оба могут на миг существовать вместе.
        assertTrue(d.addresses.none { it.first == "172.19.0.1" })
    }

    @Test
    fun blockedHoldTakesEverythingButTheAppItself() {
        val b = holdTunSpec(HoldMode.BLOCKED, "com.tayravpn.app")
        assertEquals(listOf("0.0.0.0" to 0, "::" to 0), b.routes)
        assertEquals("172.19.0.6", b.dns)
        assertEquals(listOf("com.tayravpn.app"), b.disallowed)
    }

    @Test
    fun planJsonRoundTripAndStrictCodes() {
        val p = HoldPlan(HoldReason.CONNECTING, HoldMode.BLOCKED)
        assertEquals("""{"reason":"connecting","mode":"blocked"}""".let { JSONObject(it).toString() }.length, p.toJson().toString().length)
        assertEquals(p, HoldPlan.fromJson(p.toJson()))
        assertEquals("reason=connecting mode=blocked", p.describe())
        try {
            HoldPlan.fromJson(JSONObject("""{"reason":"sleep","mode":"direct"}"""))
            throw AssertionError("unknown reason accepted")
        } catch (e: JSONException) {
            assertTrue(e.message!!.contains("sleep"))
        }
    }
}
