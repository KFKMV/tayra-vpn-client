package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RunGuardTest {
    @Test
    fun sameRunIsCurrent() {
        assertEquals(ReplyFate.CURRENT, replyFate(RunTicket(3, 7), RunTicket(3, 7)))
    }

    /**
     * Дыра Ф1-10: новая лента заменяла туннель, сеть в это время пропала (переподключение сменило номер прогона), замена
     * не удалась и закрыла TUN — отказ отбрасывался, служба оставалась «Переподключение…» без TUN, трафик шёл мимо VPN.
     * Теперь отказ в том же подключении показывается всегда.
     */
    @Test
    fun replacementFailureDuringReconnectIsShown() {
        val started = RunTicket(connection = 3, run = 7)
        val afterNetworkLoss = RunTicket(connection = 3, run = 8)
        val fate = replyFate(started, afterNetworkLoss)
        assertEquals(ReplyFate.SAME_CONNECTION, fate)
        assertTrue(failureMustBeShown(fate))
        // Удачная замена в то же время — новый туннель становится текущим (лента и вход — его).
        assertTrue(replacementMustBeAdopted(fate))
    }

    @Test
    fun finishedConnectionIsStale() {
        // Отключили (endRun) или подключились заново: итог старого подключения не нужен — его stopTunnel уже в очереди.
        val fate = replyFate(RunTicket(3, 7), RunTicket(4, 9))
        assertEquals(ReplyFate.STALE, fate)
        assertFalse(failureMustBeShown(fate))
        assertFalse(replacementMustBeAdopted(fate))
    }
}
