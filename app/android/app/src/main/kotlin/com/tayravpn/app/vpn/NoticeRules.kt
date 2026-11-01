package com.tayravpn.app.vpn

/**
 * Правило информационных уведомлений службы и обновления (docs/07-configuration.md, «Уведомления: когда они
 * уходят»): **уведомление отражает текущее состояние или уходит**. Чистые правила — проверяются JVM-тестами
 * (NoticeRulesTest); показывают и снимают уведомления [VpnNotifications] и [AfterUpdateNotice].
 *
 * Вид уведомления ([NoticeKind]) хранится в его extras ([Notices.EXTRA_KIND]): служба узнаёт его по
 * `NotificationManager.activeNotifications` — так правило работает и для уведомления, показанного до перезапуска
 * процесса `:vpn`. Уведомление без вида (показано прежней версией приложения) снимается при первом же событии.
 */
enum class NoticeKind(val code: String) {
    /** «X не отвечает — переключено на Y» с «Вернуть» (переход «Авто» после отказа). */
    SWITCHED("switched"),

    /** «Теперь Y» — переход по смене выбора или ленты. */
    CHOICE("choice"),

    /** «X снова работает — переключено обратно» (автоматический возврат на основной). */
    RETURNED("returned"),

    /** «X всё ещё не отвечает — остаётся Y» («Вернуть» не удался). */
    REVERT_FAILED("revert_failed"),

    /** «VPN не подключён» с кодом отказа. */
    FAILED("failed"),

    /** «Настройки не применились» с «Подключить». */
    SETTINGS_FAILED("settings_failed"),

    /** «Блокировка приложений не действует». */
    BLOCK_PROBLEM("block_problem"),

    /** «Tayra VPN обновлён до X — VPN подключается снова». */
    UPDATE_RECONNECTING("update_reconnecting"),

    /** «Tayra VPN обновлён до X — VPN снова подключён». */
    UPDATE_CONNECTED("update_connected"),

    /** «Tayra VPN обновлён до X — VPN не подключился снова (код)» с «Открыть». */
    UPDATE_FAILED("update_failed"),

    /** «Tayra VPN обновлён до X — VPN не подключён: нужно разрешение VPN». */
    UPDATE_PERMISSION("update_permission"),

    /** «Tayra VPN обновлён до X — нажмите, чтобы открыть приложение» (VPN перед обновлением был выключен). */
    UPDATE_OPEN("update_open"),

    /** «VPN передан другому приложению» с «Подключить» (onRevoke; AutoStart.kt). */
    HANDED_OVER("handed_over"),

    /** «Tayra не подключилась при включении телефона» с причиной и «Открыть» (BootReceiver; AutoStart.kt). */
    BOOT_NOT_CONNECTED("boot_not_connected"),
    ;

    companion object {
        fun of(code: String?): NoticeKind? = entries.firstOrNull { it.code == code }
    }
}

/** Событие, после которого уведомление может стать неактуальным. */
enum class NoticeEvent(val code: String) {
    /** Служба дошла до «подключено» (кроме возврата после регулярной проверки). */
    VPN_CONNECTED("vpn_connected"),

    /** VPN выключен («не подключено» без отказа). */
    VPN_OFF("vpn_off"),

    /** Отказ подключения или подбора (состояние «ошибка»). */
    VPN_FAILED("vpn_failed"),

    /** «Вернуть» удался: VPN снова на варианте до перехода. */
    REVERTED("reverted"),

    /** Интерфейс приложения открыт (привязался к службе). */
    APP_OPENED("app_opened"),

    /** Блокировка приложений снова действует или больше не нужна. */
    BLOCK_PROBLEM_GONE("block_problem_gone"),
}

/** Что сделать с показанным уведомлением после события. */
sealed interface NoticeStep {
    data object Keep : NoticeStep

    /** Снять; [reason] — в журнал. */
    data class Remove(val reason: String) : NoticeStep

    /** Уведомление обновления — «VPN снова подключён» (с коротким сроком). */
    data object UpdateConnected : NoticeStep

    /** Уведомление обновления — «VPN не подключился снова» с кодом и «Открыть». */
    data object UpdateFailed : NoticeStep
}

object NoticeRules {
    /**
     * Срок уведомления о переходе с «Вернуть»: страховка, если служба не снимет его сама (процесс `:vpn` убит
     * системой). Обычно оно уходит раньше: отключение, отказ, «Вернуть», возврат на основной, новый переход.
     */
    const val SWITCH_TIMEOUT_MS = 30 * 60_000L

    /** Срок сообщений «уже сделано» (возврат на основной, «Теперь Y», «Вернуть» не удался): прочитать, и всё. */
    const val INFO_TIMEOUT_MS = 2 * 60_000L

    /** «VPN подключается снова» после обновления: страховка, если итог подключения не дойдёт (служба убита). */
    const val UPDATE_RECONNECTING_TIMEOUT_MS = 10 * 60_000L

    /** «VPN снова подключён» после обновления. */
    const val UPDATE_CONNECTED_TIMEOUT_MS = 2 * 60_000L

    /** «Tayra VPN обновлён — открыть приложение» (VPN не трогали): новость, а не состояние. */
    const val UPDATE_OPEN_TIMEOUT_MS = 60 * 60_000L

    /**
     * Срок уведомления (`Notification.Builder.setTimeoutAfter`); null — без срока: оно отражает состояние, которое
     * держится, пока служба не изменит его сама (отказ VPN, нужно разрешение, блокировка не действует).
     */
    fun timeoutMs(kind: NoticeKind): Long? = when (kind) {
        NoticeKind.SWITCHED -> SWITCH_TIMEOUT_MS
        NoticeKind.CHOICE, NoticeKind.RETURNED, NoticeKind.REVERT_FAILED -> INFO_TIMEOUT_MS
        NoticeKind.UPDATE_RECONNECTING -> UPDATE_RECONNECTING_TIMEOUT_MS
        NoticeKind.UPDATE_CONNECTED -> UPDATE_CONNECTED_TIMEOUT_MS
        NoticeKind.UPDATE_OPEN -> UPDATE_OPEN_TIMEOUT_MS
        NoticeKind.FAILED, NoticeKind.SETTINGS_FAILED, NoticeKind.BLOCK_PROBLEM,
        NoticeKind.UPDATE_FAILED, NoticeKind.UPDATE_PERMISSION, NoticeKind.HANDED_OVER, NoticeKind.BOOT_NOT_CONNECTED -> null
    }

    /** Что сделать с показанным уведомлением вида [kind] (null — без вида, от прежней версии) после [event]. */
    fun decide(kind: NoticeKind?, event: NoticeEvent): NoticeStep {
        if (kind == null) return NoticeStep.Remove("it was shown by an earlier version of the app")
        return when (kind) {
            NoticeKind.SWITCHED, NoticeKind.CHOICE, NoticeKind.RETURNED, NoticeKind.REVERT_FAILED -> when (event) {
                NoticeEvent.VPN_OFF -> NoticeStep.Remove("the vpn is off")
                NoticeEvent.VPN_FAILED -> NoticeStep.Remove("the vpn stopped")
                NoticeEvent.REVERTED -> NoticeStep.Remove("the vpn is back on the previous variant")
                else -> NoticeStep.Keep
            }
            NoticeKind.FAILED, NoticeKind.SETTINGS_FAILED, NoticeKind.BLOCK_PROBLEM -> when (event) {
                NoticeEvent.VPN_CONNECTED -> NoticeStep.Remove("the vpn is connected")
                NoticeEvent.APP_OPENED -> NoticeStep.Remove("the app is open and shows the same")
                NoticeEvent.BLOCK_PROBLEM_GONE ->
                    if (kind == NoticeKind.BLOCK_PROBLEM) NoticeStep.Remove("app blocking works again or is not needed") else NoticeStep.Keep
                else -> NoticeStep.Keep
            }
            NoticeKind.UPDATE_RECONNECTING -> when (event) {
                NoticeEvent.VPN_CONNECTED -> NoticeStep.UpdateConnected
                NoticeEvent.VPN_FAILED -> NoticeStep.UpdateFailed
                NoticeEvent.VPN_OFF -> NoticeStep.Remove("the vpn was turned off before it connected again")
                else -> NoticeStep.Keep
            }
            NoticeKind.UPDATE_CONNECTED -> when (event) {
                NoticeEvent.VPN_OFF, NoticeEvent.VPN_FAILED -> NoticeStep.Remove("the vpn is no longer connected")
                NoticeEvent.APP_OPENED -> NoticeStep.Remove("the app is open")
                else -> NoticeStep.Keep
            }
            NoticeKind.UPDATE_FAILED, NoticeKind.UPDATE_PERMISSION -> when (event) {
                NoticeEvent.VPN_CONNECTED -> NoticeStep.Remove("the vpn is connected")
                NoticeEvent.APP_OPENED -> NoticeStep.Remove("the app is open")
                else -> NoticeStep.Keep
            }
            NoticeKind.UPDATE_OPEN -> when (event) {
                NoticeEvent.APP_OPENED -> NoticeStep.Remove("the app is open")
                else -> NoticeStep.Keep
            }
            // VPN у другого приложения, пока пользователь не подключит Tayra: «не подключено» и отказ его не снимают (отказ
            // нового подключения заменяет его своим уведомлением на том же номере).
            NoticeKind.HANDED_OVER -> when (event) {
                NoticeEvent.VPN_CONNECTED -> NoticeStep.Remove("the vpn is connected")
                NoticeEvent.APP_OPENED -> NoticeStep.Remove("the app is open and shows the same")
                else -> NoticeStep.Keep
            }
            NoticeKind.BOOT_NOT_CONNECTED -> when (event) {
                NoticeEvent.VPN_CONNECTED -> NoticeStep.Remove("the vpn is connected")
                NoticeEvent.APP_OPENED -> NoticeStep.Remove("the app is open")
                else -> NoticeStep.Keep
            }
        }
    }

    /**
     * Почему Android снял уведомление сам (deleteIntent: срок вышел, пользователь смахнул или очистил все): по времени
     * показа [postedAtMs] и сроку [timeoutMs]. Часы могли сдвинуться — тогда «срок вышел или смахнуто».
     */
    fun goneReason(postedAtMs: Long, timeoutMs: Long?, nowMs: Long): String = when {
        timeoutMs == null -> "dismissed by the user"
        nowMs < postedAtMs -> "its time ran out or the user dismissed it (the clock changed)"
        nowMs - postedAtMs >= timeoutMs - GONE_SLACK_MS -> "its time ran out (${timeoutMs / 1000} s)"
        else -> "dismissed by the user"
    }

    /** Запас на задержку доставки deleteIntent и точность часов при разборе [goneReason]. */
    const val GONE_SLACK_MS = 2_000L

    /** Сроки — строкой для журнала при запуске службы (`notice defaults: … (default)`). */
    fun describe(): String = "switch_timeout_s=${SWITCH_TIMEOUT_MS / 1000} info_timeout_s=${INFO_TIMEOUT_MS / 1000} " +
        "update_reconnecting_timeout_s=${UPDATE_RECONNECTING_TIMEOUT_MS / 1000} " +
        "update_connected_timeout_s=${UPDATE_CONNECTED_TIMEOUT_MS / 1000} update_open_timeout_s=${UPDATE_OPEN_TIMEOUT_MS / 1000}"
}
