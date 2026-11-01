package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LanLineTest {
    @Test
    fun lanBypassFromTheFeed() {
        assertEquals(true, lanBypassOf("""{"settings":{"lan_bypass":true}}""".toByteArray()))
        assertEquals(false, lanBypassOf("""{"settings":{"lan_bypass":false}}""".toByteArray()))
        assertNull(lanBypassOf("""{"settings":{}}""".toByteArray()))
        assertNull(lanBypassOf("""{"active":true}""".toByteArray()))
        assertNull(lanBypassOf("""{"settings":{"lan_bypass":"yes"}}""".toByteArray()))
        assertNull(lanBypassOf("not json".toByteArray()))
    }

    @Test
    fun lanReachAppsBySystem() {
        assertEquals(3, lanReachApps("disallowed", 3, null, emptySet()))
        assertEquals(0, lanReachApps("disallowed", 0, null, emptySet()))
        val installed = listOf("a", "b", "c", "d", "own", "a")
        assertEquals(3, lanReachApps("allowed", 0, installed, setOf("a", "own", "blocked")))
        assertNull(lanReachApps("allowed", 0, null, setOf("a")))
        assertEquals(0, lanReachApps("none", 0, installed, emptySet()))
    }

    @Test
    fun lineOnlyWithAnAppsModeAndClosedLan() {
        assertEquals(
            LogLine(
                "info",
                "lan: closed for apps in tayra, including direct through tayra; 2 app(s) hidden from the vpn by the " +
                    "system still reach the lan (android)",
            ),
            lanLine(false, "only", 2),
        )
        assertEquals(
            LogLine("info", "lan: closed for all apps, including direct through tayra; no app is hidden from the vpn by the system"),
            lanLine(false, "bypass", 0),
        )
        assertEquals("info", lanLine(false, "bypass", null)!!.level)
        assertEquals(
            "lan: closed for apps in tayra, including direct through tayra; apps hidden from the vpn by the system " +
                "still reach the lan (android), their number is unknown",
            lanLine(false, "bypass", null)!!.text,
        )
        assertNull(lanLine(true, "only", 3))
        assertNull(lanLine(false, "all", 0))
        assertNull(lanLine(null, "all", null))
        // «Все через VPN» со скрытыми приложениями: система их исключила — они видят локальную сеть, строка с числом.
        assertEquals(
            "lan: closed for apps in tayra, including direct through tayra; 1 app(s) hidden from the vpn by the system " +
                "still reach the lan (android)",
            lanLine(false, "all", 1)!!.text,
        )
        assertNull(lanLine(true, "all", 1))
        assertEquals("warn", lanLine(null, "bypass", null)!!.level)
    }
}
