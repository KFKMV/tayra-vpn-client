package com.tayravpn.app.vpn

/**
 * Ожидание ленты перед подключением (docs/07, «Лента в службе», «Ожидание ленты при подключении»): подключение
 * запускает ровно одно — ответ на запрос ленты или срок [waitMillis], если сохранённая лента есть. Полевой отчёт 0.1.5
 * (27.10.2026): служба молча ждала ответ 20 с. Чистый Kotlin (ConnectFeedGateTest); не потокобезопасен — служба зовёт
 * его с главного потока. [T] — с чем запускать подключение (сохранённая лента, последний рабочий вход).
 */
class ConnectFeedGate<T>(val waitMillis: Long) {
    init {
        require(waitMillis > 0) { "waitMillis must be positive" }
    }

    private var run: Int? = null
    private var data: T? = null

    /**
     * Подключение [run] ждёт ленту с данными [w]. Ответ — срок ожидания в мс (есть сохранённая лента: по сроку
     * подключение пойдёт с ней) или null — ждать ответа без срока (подключаться не по чему).
     */
    fun begin(run: Int, w: T, hasSaved: Boolean): Long? {
        this.run = run
        data = w
        return if (hasSaved) waitMillis else null
    }

    /** Срок вышел: данные, если подключение [run] всё ещё ждёт (запуск с сохранённой лентой); иначе null. */
    fun timedOut(run: Int): T? = take(run)

    /** Ответ пришёл: данные, если подключение [run] ещё ждёт (запуск с этой лентой); null — запущено по сроку или остановлено. */
    fun arrived(run: Int): T? = take(run)

    /** Подключение кончилось (endRun): ничего не ждёт. */
    fun clear() {
        run = null
        data = null
    }

    private fun take(run: Int): T? {
        if (this.run != run) return null
        val d = data
        clear()
        return d
    }
}
