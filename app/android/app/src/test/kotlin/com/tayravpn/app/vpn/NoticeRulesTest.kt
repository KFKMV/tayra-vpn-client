package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Уведомление отражает текущее состояние или уходит (NoticeRules.kt). */
class NoticeRulesTest {
    private fun removed(kind: NoticeKind?, event: NoticeEvent) = NoticeRules.decide(kind, event) is NoticeStep.Remove

    @Test
    fun switchNoticesGoWhenTheVpnStopsOrIsReverted() {
        for (k in listOf(NoticeKind.SWITCHED, NoticeKind.CHOICE, NoticeKind.RETURNED, NoticeKind.REVERT_FAILED)) {
            assertTrue("$k off", removed(k, NoticeEvent.VPN_OFF))
            assertTrue("$k failed", removed(k, NoticeEvent.VPN_FAILED))
            assertTrue("$k reverted", removed(k, NoticeEvent.REVERTED))
            // Новый переход — это замена под тем же номером, а не снятие; «подключено» и открытие приложения не меняют
            // того, что переход был.
            assertEquals("$k connected", NoticeStep.Keep, NoticeRules.decide(k, NoticeEvent.VPN_CONNECTED))
            assertEquals("$k opened", NoticeStep.Keep, NoticeRules.decide(k, NoticeEvent.APP_OPENED))
        }
    }

    @Test
    fun failuresStayUntilTheVpnConnectsOrTheAppIsOpen() {
        for (k in listOf(NoticeKind.FAILED, NoticeKind.SETTINGS_FAILED, NoticeKind.BLOCK_PROBLEM)) {
            assertEquals("$k off", NoticeStep.Keep, NoticeRules.decide(k, NoticeEvent.VPN_OFF))
            assertEquals("$k failed", NoticeStep.Keep, NoticeRules.decide(k, NoticeEvent.VPN_FAILED))
            assertTrue("$k connected", removed(k, NoticeEvent.VPN_CONNECTED))
            assertTrue("$k opened", removed(k, NoticeEvent.APP_OPENED))
            assertNull("$k has no time limit", NoticeRules.timeoutMs(k))
        }
        assertTrue(removed(NoticeKind.BLOCK_PROBLEM, NoticeEvent.BLOCK_PROBLEM_GONE))
        assertEquals(NoticeStep.Keep, NoticeRules.decide(NoticeKind.FAILED, NoticeEvent.BLOCK_PROBLEM_GONE))
    }

    @Test
    fun theUpdateNoticeFollowsTheReconnect() {
        val k = NoticeKind.UPDATE_RECONNECTING
        assertEquals(NoticeStep.UpdateConnected, NoticeRules.decide(k, NoticeEvent.VPN_CONNECTED))
        assertEquals(NoticeStep.UpdateFailed, NoticeRules.decide(k, NoticeEvent.VPN_FAILED))
        assertTrue(removed(k, NoticeEvent.VPN_OFF))
        assertEquals(NoticeStep.Keep, NoticeRules.decide(k, NoticeEvent.APP_OPENED))
        // «Снова подключён» уходит само и при отключении; «не подключился» — когда VPN подключат или откроют приложение.
        assertEquals(NoticeRules.UPDATE_CONNECTED_TIMEOUT_MS, NoticeRules.timeoutMs(NoticeKind.UPDATE_CONNECTED))
        assertTrue(removed(NoticeKind.UPDATE_CONNECTED, NoticeEvent.VPN_OFF))
        assertEquals(NoticeStep.Keep, NoticeRules.decide(NoticeKind.UPDATE_CONNECTED, NoticeEvent.VPN_CONNECTED))
        assertTrue(removed(NoticeKind.UPDATE_FAILED, NoticeEvent.VPN_CONNECTED))
        assertTrue(removed(NoticeKind.UPDATE_FAILED, NoticeEvent.APP_OPENED))
        assertNull(NoticeRules.timeoutMs(NoticeKind.UPDATE_FAILED))
        assertTrue(removed(NoticeKind.UPDATE_PERMISSION, NoticeEvent.VPN_CONNECTED))
        assertTrue(removed(NoticeKind.UPDATE_OPEN, NoticeEvent.APP_OPENED))
        assertEquals(NoticeStep.Keep, NoticeRules.decide(NoticeKind.UPDATE_OPEN, NoticeEvent.VPN_OFF))
    }

    @Test
    fun aNoticeOfAnEarlierVersionGoesAtTheFirstEvent() {
        for (e in NoticeEvent.entries) assertTrue("$e", removed(null, e))
    }

    @Test
    fun informationNoticesHaveATimeLimit() {
        assertEquals(NoticeRules.SWITCH_TIMEOUT_MS, NoticeRules.timeoutMs(NoticeKind.SWITCHED))
        for (k in listOf(NoticeKind.CHOICE, NoticeKind.RETURNED, NoticeKind.REVERT_FAILED)) {
            assertEquals("$k", NoticeRules.INFO_TIMEOUT_MS, NoticeRules.timeoutMs(k))
        }
        assertEquals(NoticeRules.UPDATE_RECONNECTING_TIMEOUT_MS, NoticeRules.timeoutMs(NoticeKind.UPDATE_RECONNECTING))
        assertEquals(NoticeRules.UPDATE_OPEN_TIMEOUT_MS, NoticeRules.timeoutMs(NoticeKind.UPDATE_OPEN))
        assertEquals(
            "switch_timeout_s=1800 info_timeout_s=120 update_reconnecting_timeout_s=600 update_connected_timeout_s=120 " +
                "update_open_timeout_s=3600",
            NoticeRules.describe(),
        )
    }

    @Test
    fun kindsRoundTripByCode() {
        for (k in NoticeKind.entries) assertEquals(k, NoticeKind.of(k.code))
        assertNull(NoticeKind.of("unknown"))
        assertNull(NoticeKind.of(null))
    }

    @Test
    fun goneReasonTellsTimeoutFromDismissal() {
        val t = NoticeRules.INFO_TIMEOUT_MS
        assertTrue(NoticeRules.goneReason(1_000, t, 1_000 + t).startsWith("its time ran out"))
        assertTrue(NoticeRules.goneReason(1_000, t, 1_000 + t - NoticeRules.GONE_SLACK_MS).startsWith("its time ran out"))
        assertEquals("dismissed by the user", NoticeRules.goneReason(1_000, t, 1_000 + t / 2))
        assertEquals("dismissed by the user", NoticeRules.goneReason(1_000, null, 1_000_000))
        assertTrue(NoticeRules.goneReason(5_000, t, 1_000).contains("clock changed"))
    }
}
