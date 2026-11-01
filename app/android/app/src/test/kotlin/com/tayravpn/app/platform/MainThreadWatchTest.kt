package com.tayravpn.app.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class MainThreadWatchTest {
    @Test
    fun onTimeTicksAreNoStall() {
        val m = StallMeter(tickMs = 100, thresholdMs = 250)
        assertNull(m.tick(1_000))
        assertNull(m.tick(1_100))
        // Опоздание меньше порога — не зависание.
        assertNull(m.tick(1_449))
    }

    @Test
    fun aLateTickIsTheStall() {
        val m = StallMeter(tickMs = 100, thresholdMs = 250)
        m.tick(1_000)
        // Задача пришла через 700 мс вместо 100: поток был занят 600 мс.
        assertEquals(600L, m.tick(1_700))
        // Опоздание считается от прошлой задачи, а не копится.
        assertNull(m.tick(1_800))
        assertEquals(250L, m.tick(2_150))
    }

    @Test
    fun resetForgetsThePause() {
        val m = StallMeter(tickMs = 100, thresholdMs = 250)
        m.tick(1_000)
        m.reset()
        // Активность была в фоне 10 с: это не зависание.
        assertNull(m.tick(11_000))
        assertNull(m.tick(11_100))
    }

    @Test
    fun valuesOutOfBoundsAreRefused() {
        assertThrows(IllegalArgumentException::class.java) { StallMeter(tickMs = 5, thresholdMs = 250) }
        assertThrows(IllegalArgumentException::class.java) { StallMeter(tickMs = 100, thresholdMs = 20_000) }
    }
}
