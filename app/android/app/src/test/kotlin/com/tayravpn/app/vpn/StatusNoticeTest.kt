package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StatusNoticeTest {
    /** Содержимое как у VpnNotifications.statusContent, без ресурсов Android: имя состояния или текст блокировки. */
    private fun content(s: VpnState, blocking: Boolean = false, blockNotice: Boolean = true): StatusContent {
        val b = blocking && (s == VpnState.Disconnected || s is VpnState.Failed)
        return StatusContent(if (b) "blocking" else s.name(), statusButton(s), quiet = quietBlockNotice(b, blockNotice))
    }

    /**
     * Шторка Android: что в ней видно. [late] — уведомление startForeground, которое система покажет позже прямого
     * notify (поток ActivityManager); [shed] — обновление, которое система отбросила (чаще 5 в секунду).
     */
    private class Shade {
        var visible: StatusContent? = null
        var late: StatusContent? = null
        fun notify(c: StatusContent, shed: Boolean = false) {
            if (!shed) visible = c
        }
        fun deliverLate() {
            late?.let { visible = it }
            late = null
        }
    }

    /**
     * Полевой отчёт 0.1.4 с «Без интернета»: запуск переднего плана пришёл, когда уже шло отключение («Отключение…»
     * через startForeground), итог «блокирует N приложений» ушёл прямым notify раньше него — шторка застряла на
     * «Отключение…». Повтор через SETTLE_MS показывает итог.
     */
    @Test
    fun lateForegroundNotificationIsOverwrittenBySettle() {
        val n = StatusNotice()
        val shade = Shade()
        n.foreground(content(VpnState.Disconnecting))
        shade.late = content(VpnState.Disconnecting)
        val final = content(VpnState.Disconnected, blocking = true)
        assertTrue(n.update(final))
        shade.notify(final)
        shade.deliverLate()
        assertEquals(content(VpnState.Disconnecting), shade.visible)
        val again = n.settle()
        assertEquals(final, again)
        shade.notify(again!!)
        assertEquals(final, shade.visible)
        assertEquals(StatusButton.CONNECT, shade.visible!!.button)
        // Повтор — один на серию изменений.
        assertNull(n.settle())
    }

    /** Итоговое обновление отброшено системой (частые обновления): повтор его восстанавливает. */
    @Test
    fun shedFinalUpdateIsRestored() {
        val n = StatusNotice()
        val shade = Shade()
        for (s in listOf(VpnState.Connecting, VpnState.Disconnecting)) {
            if (n.update(content(s))) shade.notify(content(s))
        }
        val final = content(VpnState.Disconnected, blocking = true)
        assertTrue(n.update(final))
        shade.notify(final, shed = true)
        assertEquals(content(VpnState.Disconnecting), shade.visible)
        shade.notify(n.settle()!!)
        assertEquals(final, shade.visible)
    }

    /** То же содержимое не отправляется повторно (каждый итог замера звал notify) — обновлений меньше. */
    @Test
    fun sameContentIsNotSentAgain() {
        val n = StatusNotice()
        assertTrue(n.update(content(VpnState.Probing)))
        assertFalse(n.update(content(VpnState.Probing)))
        assertFalse(n.update(content(VpnState.Probing)))
        assertTrue(n.update(content(VpnState.Connected(1))))
        assertEquals(content(VpnState.Connected(1)), n.settle())
    }

    /**
     * Выключили «Показывать уведомление о блокировке» при работающей блокировке: текст тот же, канал другой — это новое
     * содержимое, оно отправляется и повторяется; включили обратно — снова новое.
     */
    @Test
    fun channelChangeIsNewContent() {
        val n = StatusNotice()
        val loud = content(VpnState.Disconnected, blocking = true)
        val quiet = content(VpnState.Disconnected, blocking = true, blockNotice = false)
        assertFalse(loud.quiet)
        assertTrue(quiet.quiet)
        assertTrue(n.update(loud))
        assertTrue(n.update(quiet))
        assertEquals(quiet, n.settle())
        assertFalse(n.update(quiet))
        assertTrue(n.update(loud))
        // Состояние подключения — всегда в канале «Состояние VPN», настройка на него не влияет.
        assertFalse(content(VpnState.Connected(1), blockNotice = false).quiet)
    }

    /** Снятое уведомление (stopForeground) не возвращается повтором; следующее после снятия — новое. */
    @Test
    fun removedNotificationIsNotRepeated() {
        val n = StatusNotice()
        n.update(content(VpnState.Disconnecting))
        n.removed()
        assertNull(n.settle())
        assertNull(n.shown)
        assertTrue(n.update(content(VpnState.Disconnecting)))
    }

    /** Остановка без блокировки: передний план из позднего startForegroundService снимается; с блокировкой — остаётся. */
    @Test
    fun lateForegroundStart() {
        assertTrue(foregroundStartIsLate(VpnState.Disconnected, blockWanted = false))
        assertTrue(foregroundStartIsLate(VpnState.Failed("network_unavailable", Action.RETRY), blockWanted = false))
        assertFalse(foregroundStartIsLate(VpnState.Disconnected, blockWanted = true))
        // Отключение ещё идёт или подключение работает — передний план нужен (снимет его остановка).
        for (s in listOf(VpnState.Connecting, VpnState.Probing, VpnState.Disconnecting, VpnState.Connected(1), VpnState.Selecting)) {
            assertFalse(s.name(), foregroundStartIsLate(s, blockWanted = false))
        }
    }
}
