package com.tayravpn.app.platform

import android.os.Handler
import android.os.SystemClock
import android.util.Log

/**
 * Опоздание задачи главного потока (чистый Kotlin, проверяет MainThreadWatchTest): задача ставится раз в [tickMs] мс;
 * пришла на [thresholdMs] мс и больше позже срока — поток был занят столько времени.
 */
class StallMeter(val tickMs: Long, val thresholdMs: Long) {
    init {
        require(tickMs in MIN_TICK_MS..MAX_TICK_MS) { "main thread watch: tick must be $MIN_TICK_MS..$MAX_TICK_MS ms, got $tickMs" }
        require(thresholdMs in MIN_THRESHOLD_MS..MAX_THRESHOLD_MS) {
            "main thread watch: threshold must be $MIN_THRESHOLD_MS..$MAX_THRESHOLD_MS ms, got $thresholdMs"
        }
    }

    private var last: Long? = null

    /** С начала: после паузы активности прошедшее время — не зависание. */
    fun reset() {
        last = null
    }

    /** Задача выполнилась в [nowMs]; ответ — сколько поток был занят (опоздание), если не меньше порога, иначе null. */
    fun tick(nowMs: Long): Long? {
        val prev = last
        last = nowMs
        if (prev == null) return null
        val late = nowMs - prev - tickMs
        return if (late >= thresholdMs) late else null
    }

    companion object {
        const val MIN_TICK_MS = 10L
        const val MAX_TICK_MS = 1_000L
        const val MIN_THRESHOLD_MS = 50L
        const val MAX_THRESHOLD_MS = 10_000L
    }
}

/**
 * Слежение за главным потоком Android процесса интерфейса (docs/07, «Зависания интерфейса»): пока он занят (работа
 * MainActivity и мостов Pigeon без TaskQueue), Flutter не получает касаний и сигналов кадров — интерфейс стоит, хотя
 * Dart свободен, и FrameTiming этого не видит. Включает интерфейс ([configure], PlatformHostApi.watchMainThread);
 * работает, только пока активность на экране ([resume]/[pause]). Зависание — строка в logcat и [report] (интерфейсу, в
 * его журнал с экраном и последним действием).
 */
class MainThreadWatch(private val handler: Handler, private val report: (Long) -> Unit) {
    private var meter: StallMeter? = null
    private var resumed = false
    private var posted = false

    private val tick = object : Runnable {
        override fun run() {
            posted = false
            val m = meter ?: return
            if (!resumed) return
            m.tick(SystemClock.uptimeMillis())?.let { late ->
                Log.w(TAG, "android main thread was busy for $late ms (threshold ${m.thresholdMs} ms)")
                report(late)
            }
            schedule(m)
        }
    }

    /** Значения от интерфейса; неверные — IllegalArgumentException (до интерфейса — ошибкой Pigeon). */
    fun configure(tickMs: Long, thresholdMs: Long) {
        val m = StallMeter(tickMs, thresholdMs)
        meter = m
        Log.i(TAG, "android main thread watch: a task every $tickMs ms, a stall from $thresholdMs ms late")
        if (resumed) restart(m)
    }

    fun resume() {
        resumed = true
        meter?.let { restart(it) }
    }

    fun pause() {
        resumed = false
        handler.removeCallbacks(tick)
        posted = false
        meter?.reset()
    }

    private fun restart(m: StallMeter) {
        handler.removeCallbacks(tick)
        posted = false
        m.reset()
        m.tick(SystemClock.uptimeMillis())
        schedule(m)
    }

    private fun schedule(m: StallMeter) {
        if (posted) return
        posted = true
        handler.postDelayed(tick, m.tickMs)
    }

    private companion object {
        const val TAG = "TayraMainThread"
    }
}
