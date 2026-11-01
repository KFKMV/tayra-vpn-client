package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Кто запускает подключение: ответ на запрос ленты или срок (полевой отчёт 0.1.5: 20 с молчаливого ожидания). */
class ConnectFeedGateTest {
    @Test
    fun aQuickAnswerStartsTheConnectionAndTheTimeoutDoesNothing() {
        val g = ConnectFeedGate<String>(3_000)
        assertEquals(3_000L, g.begin(1, "saved", hasSaved = true))
        assertEquals("saved", g.arrived(1))
        assertNull(g.timedOut(1))
    }

    @Test
    fun aSlowAnswerDoesNotHoldTheConnection() {
        val g = ConnectFeedGate<String>(3_000)
        g.begin(1, "saved", hasSaved = true)
        // Срок вышел — подключение с сохранённой; ответ через 20 с подключение уже не запускает (лента — после).
        assertEquals("saved", g.timedOut(1))
        assertNull(g.arrived(1))
    }

    @Test
    fun withoutASavedFeedTheAnswerIsAwaitedAndAStoppedConnectionIsIgnored() {
        val g = ConnectFeedGate<String>(3_000)
        assertNull(g.begin(1, "none", hasSaved = false))
        assertEquals("none", g.arrived(1))
        g.begin(2, "saved", hasSaved = true)
        // Подключение 2 остановили и начали 3: ответ и срок подключения 2 ничего не запускают.
        g.begin(3, "saved3", hasSaved = true)
        assertNull(g.arrived(2))
        assertNull(g.timedOut(2))
        g.clear()
        assertNull(g.arrived(3))
    }
}
