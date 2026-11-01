package com.tayravpn.app.vpn

/**
 * Содержимое постоянного уведомления службы: текст, кнопка ([statusButton]) и канал — [quiet]: уведомление блокировки в
 * тихом канале «Блокировка приложений (тихо)» (настройка `vpn_block_notice` выключена, [quietBlockNotice]), иначе —
 * «Состояние VPN». Остальное в нём (заголовок, значок, открытие приложения) не меняется, поэтому одинаковое содержимое —
 * одинаковое уведомление; смена канала при том же тексте — новое содержимое, оно отправляется.
 */
data class StatusContent(val text: String, val button: StatusButton?, val quiet: Boolean)

/**
 * Что показано в постоянном уведомлении и когда отправить его ещё раз (VpnNotifications.updateStatus). Чистый Kotlin:
 * правила проверяют unit-тесты на JVM. Главный поток.
 *
 * Зачем (полевой отчёт 0.1.4, 26.10.2026: «Подключить» и сразу «Отключить» — приложение показывает «Подключить», а
 * уведомление остаётся «Отключение…»). Android теряет и переставляет обновления уведомления, не сообщая приложению:
 * - обновления одного приложения чаще 5 в секунду NotificationManagerService отбрасывает (`max_notification_enqueue_rate`,
 *   в журнале Android только «Shedding …»): подключение и сразу отключение — 4–6 обновлений за доли секунды, и
 *   пропадало последнее, итоговое;
 * - уведомление из startForeground система показывает через свой поток (ActivityManager), а notify приложения идёт
 *   напрямую: «Отключение…» из startForeground могло прийти после итогового notify и остаться.
 *
 * Поэтому одинаковое содержимое повторно не отправляется (обновлений меньше), а через [SETTLE_MS] после последнего
 * изменения итоговое содержимое отправляется ещё раз (это не подстановка: то же состояние, что уже должно быть видно).
 * Снятое уведомление (stopForeground, конец службы) не повторяется — иначе оно вернулось бы без службы переднего плана
 * и не убиралось бы (ongoing).
 */
class StatusNotice {
    /** Последнее отправленное содержимое; null — уведомления нет (не показано или снято). */
    var shown: StatusContent? = null
        private set

    /** После последнего изменения повтор ещё не отправлен. */
    var settlePending = false
        private set

    /** Обновление уведомления: true — содержимое новое, его надо отправить (и поставить повтор); false — то же. */
    fun update(c: StatusContent): Boolean {
        if (c == shown) return false
        shown = c
        settlePending = true
        return true
    }

    /** Уведомление отдано startForeground: оно показывается через систему, поэтому повтор нужен всегда. */
    fun foreground(c: StatusContent) {
        shown = c
        settlePending = true
    }

    /** Подошёл срок повтора: что отправить ещё раз; null — повтор не нужен (уже был или уведомление снято). */
    fun settle(): StatusContent? {
        if (!settlePending) return null
        settlePending = false
        return shown
    }

    /** Уведомление снято (stopForeground, конец службы): ничего не повторять, следующее обновление — новое. */
    fun removed() {
        shown = null
        settlePending = false
    }

    companion object {
        /**
         * Через сколько после последнего изменения уведомление отправляется ещё раз. 1,5 с: после серии обновлений
         * оценка частоты у NotificationManagerService (скользящее среднее промежутков) опускается ниже 5 в секунду, и
         * повтор не отбрасывается; дольше — дольше виден неверный текст, если обновление всё же пропало.
         */
        const val SETTLE_MS = 1_500L
    }
}

/**
 * Пришёл ли запуск переднего плана (ACTION_FOREGROUND, startForegroundService при «Подключить») уже после остановки:
 * VPN не подключается и не работает ([state] — Disconnected или Failed), а блокирующий VPN не нужен ([blockWanted]:
 * план блокировки есть и его можно поднять — тогда передний план держит он, и этот же запуск шлёт settleBlocking).
 * startForeground всё равно нужен (иначе Android завершает службу), но затем передний план снимается сразу — иначе
 * уведомление «Не подключено» осталось бы навсегда.
 */
fun foregroundStartIsLate(state: VpnState, blockWanted: Boolean): Boolean =
    !blockWanted && (state == VpnState.Disconnected || state is VpnState.Failed)
