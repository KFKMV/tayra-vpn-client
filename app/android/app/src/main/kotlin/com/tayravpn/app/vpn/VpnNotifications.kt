package com.tayravpn.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.util.Log
import com.tayravpn.app.MainActivity
import com.tayravpn.app.R
import java.util.Locale

/**
 * Уведомления службы :vpn (план #91, Ф1-1 и Ф1-4): постоянное — состояние подключения (служба переднего плана), и
 * переключения — переход с причиной и кнопкой «Вернуть», возврат на основной, отказ с действием. Тексты — ресурсы
 * Android по языку системы (процесс :vpn без Flutter; docs/06-i18n-and-themes.md). Параметров серверов в текстах нет:
 * только подпись протокола и город.
 *
 * Разрешения на уведомления нет (Android 13+, POST_NOTIFICATIONS) — уведомление о переключении не показывается, это
 * пишется в журнал; переход всё равно виден в приложении (надпись под кнопкой, журнал переключений).
 *
 * [blockNotice] — настройка «Показывать уведомление о блокировке» (ServiceSettings.blockNotice): читается при каждой
 * перерисовке постоянного уведомления; выключена — уведомление блокировки в тихом канале ([quietBlockNotice]).
 *
 * Информационные уведомления (переход, возврат, отказ, блокировка не действует, обновление) отражают текущее состояние
 * или уходят (NoticeRules.kt): служба сообщает события ([settle]), нажатое снимается ([opened]), у сообщений «уже
 * сделано» — срок. Каждое снятие и замена — строка в журнале службы ([log]).
 */
class VpnNotifications(
    private val context: Context,
    private val blockNotice: () -> Boolean,
    private val log: LogSink,
    /** Шаг подключения службы (`feed`, `network`, `servers`; null — нет): текст «Подключение» уточняется им. */
    private val connectStep: () -> String? = { null },
    /** Держащий интерфейс при постоянной VPN (AlwaysOnHold.kt; null — нет): пауза — свой текст уведомления. */
    private val hold: () -> HoldPlan? = { null },
) {
    private val manager = context.getSystemService(NotificationManager::class.java)

    init {
        manager?.createNotificationChannels(
            listOf(
                NotificationChannel(CHANNEL_STATUS, context.getString(R.string.channel_status), NotificationManager.IMPORTANCE_LOW),
                NotificationChannel(CHANNEL_SWITCH, context.getString(R.string.channel_switch), NotificationManager.IMPORTANCE_DEFAULT),
                // Тихое уведомление блокировки (настройка выключена). IMPORTANCE_MIN — намерение «свернуть», но Android
                // поднимает канал с уведомлением службы переднего плана до IMPORTANCE_LOW, если MIN выбрало приложение,
                // а не пользователь (AOSP NotificationManagerService, ветки android13-release и android14-release).
                // Итог — беззвучный канал отдельно от «Состояние VPN»: свернуть или выключить его пользователь может сам
                // в системных настройках, после первого показа Android это уважает (docs/07, «Блокировка приложений»).
                NotificationChannel(CHANNEL_BLOCK_QUIET, context.getString(R.string.channel_block_quiet), NotificationManager.IMPORTANCE_MIN)
                    .apply { setShowBadge(false) },
            ),
        ) ?: Log.e(TAG, "notification manager is not available: no vpn notifications")
    }

    private val lang: String get() = Locale.getDefault().language

    /** «VLESS Reality · Нюрнберг» — подпись протокола и город на языке системы. */
    fun title(v: Variant): String = "${v.label} · ${v.cityFor(lang).ifEmpty { v.country }}"

    /**
     * Содержимое постоянного уведомления: текст состояния и кнопка ([statusButton]): «Отключить», пока VPN работает или
     * переподключается; «Отменить», пока идёт подключение; «Подключить», если VPN не подключён, а уведомление ещё
     * показано. VPN не подключён, а блокирующий VPN работает, — текст блокировки ([blockingText]); при выключенной
     * настройке [blockNotice] — в тихом канале ([StatusContent.quiet]). VPN на паузе при постоянной VPN ([hold]) —
     * «На паузе: трафик идёт напрямую, без VPN» или «…соединения заблокированы» и кнопка «Подключить».
     */
    fun statusContent(actual: VpnState, current: Variant?, block: BlockStatus? = null): StatusContent {
        // Регулярная проверка работающего туннеля в уведомлении не видна: «Подключено» (docs/07, «Фоновая проверка не
        // видна»); «проверяем интернет…» — только повтор после неудачи.
        val state = actual.shown()
        val idle = state == VpnState.Disconnected || state is VpnState.Failed
        val blocking = block?.active == true && idle
        val paused = hold()?.takeIf { it.reason == HoldReason.PAUSE && idle }
        val text = if (blocking) blockingText(block!!) else if (paused != null) context.getString(
            if (paused.mode == HoldMode.BLOCKED) R.string.status_paused_blocked else R.string.status_paused_direct,
        ) else when (state) {
            VpnState.Connecting -> context.getString(
                when (connectStep()) {
                    "feed" -> R.string.status_connecting_feed
                    "network" -> R.string.status_connecting_network
                    "servers" -> R.string.status_connecting_servers
                    else -> R.string.status_connecting
                },
            )
            VpnState.Probing -> context.getString(R.string.status_probing)
            // Смена или потеря сети: TUN поднят, служба ждёт сеть и проверяет вариант заново — это не «Не подключено».
            VpnState.Reconnecting -> context.getString(R.string.status_reconnecting)
            is VpnState.Connected -> current?.let { context.getString(R.string.status_connected, title(it)) }
                ?: context.getString(R.string.status_connecting)
            is VpnState.Checking -> current?.let { context.getString(R.string.status_checking, title(it)) }
                ?: context.getString(R.string.status_connecting)
            VpnState.Selecting -> context.getString(R.string.status_selecting)
            VpnState.Disconnecting -> context.getString(R.string.status_disconnecting)
            VpnState.Disconnected, is VpnState.Failed -> context.getString(R.string.status_failed)
        }
        return StatusContent(text, statusButton(state), quiet = quietBlockNotice(blocking, blockNotice()))
    }

    /**
     * Постоянное уведомление службы переднего плана по [c]. Кнопки шлют службе те же события, что кнопка в приложении
     * (ACTION_DISCONNECT, ACTION_CONNECT); источник в журнале — notification.
     */
    private fun status(c: StatusContent): Notification {
        val b = Notification.Builder(context, if (c.quiet) CHANNEL_BLOCK_QUIET else CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(c.text)
            .setContentIntent(openApp())
            .setOngoing(true)
            .setShowWhen(false)
        c.button?.let { button ->
            val action = if (button == StatusButton.CONNECT) TayraVpnService.ACTION_CONNECT else TayraVpnService.ACTION_DISCONNECT
            val pi = PendingIntent.getService(
                context, if (button == StatusButton.CONNECT) REQ_CONNECT else REQ_DISCONNECT,
                Intent(context, TayraVpnService::class.java).setAction(action),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val label = when (button) {
                StatusButton.DISCONNECT -> R.string.action_disconnect
                StatusButton.CANCEL -> R.string.action_cancel
                StatusButton.CONNECT -> R.string.action_connect
            }
            b.addAction(Notification.Action.Builder(null, context.getString(label), pi).build())
        }
        return b.build()
    }

    /**
     * Уведомление для startForeground. Его показывает система через свой поток — оно может прийти после следующих
     * [updateStatus], поэтому через [StatusNotice.SETTLE_MS] последнее содержимое отправляется ещё раз ([StatusNotice]).
     */
    fun foregroundStatus(state: VpnState, current: Variant?, block: BlockStatus? = null): Notification {
        val c = statusContent(state, current, block)
        notice.foreground(c)
        return status(c).also { lastStatus = it; armSettle() }
    }

    /**
     * Обновить постоянное уведомление (служба на переднем плане). То же содержимое повторно не отправляется; новое —
     * отправляется и ещё раз через [StatusNotice.SETTLE_MS]: Android отбрасывает частые обновления молча ([StatusNotice]).
     */
    fun updateStatus(state: VpnState, current: Variant?, block: BlockStatus? = null) {
        val c = statusContent(state, current, block)
        if (!notice.update(c)) return
        val n = status(c)
        lastStatus = n
        manager?.notify(ID_STATUS, n)
        armSettle()
    }

    /** Постоянное уведомление снято (stopForeground, конец службы): повтор отменяется, иначе оно вернулось бы. */
    fun statusRemoved() {
        notice.removed()
        lastStatus = null
        main.removeCallbacks(settleTask)
    }

    private val notice = StatusNotice()
    private val main = Handler(Looper.getMainLooper())
    private var lastStatus: Notification? = null
    private val settleTask = Runnable {
        val n = lastStatus
        if (notice.settle() != null && n != null) manager?.notify(ID_STATUS, n)
    }

    private fun armSettle() {
        main.removeCallbacks(settleTask)
        main.postDelayed(settleTask, StatusNotice.SETTLE_MS)
    }

    /**
     * Текст постоянного уведомления, пока VPN не подключён, а блокирующий VPN работает (AppBlock.kt): «Tayra блокирует
     * N приложений» или, при kill switch для всех, кроме выбранных, — «Kill switch: без VPN приложения не выходят в
     * интернет».
     */
    fun blockingText(b: BlockStatus): String = if (b.allExcept) {
        context.getString(R.string.status_blocking_all)
    } else {
        context.resources.getQuantityString(R.plurals.status_blocking_apps, b.apps, b.apps)
    }

    /** Блокировка нужна, но не действует (BlockProblems): текст по коду, нажатие открывает приложение. */
    fun blockProblem(code: String) {
        val text = when (code) {
            BlockProblems.PERMISSION -> context.getString(R.string.block_problem_permission)
            BlockProblems.REVOKED -> context.getString(R.string.block_problem_revoked)
            else -> context.getString(R.string.block_problem_other, code)
        }
        post(ID_BLOCK, NoticeKind.BLOCK_PROBLEM, infoBuilder(context.getString(R.string.block_problem_title), text))
    }

    /** Переход после отказа: «Hysteria2 не отвечает — переключено на VLESS Reality» и «Вернуть». */
    fun switched(from: Variant?, to: Variant) {
        if (from == null) {
            post(ID_SWITCH, NoticeKind.CHOICE, switchBuilder(context.getString(R.string.switch_choice_text, title(to))))
            return
        }
        val b = switchBuilder(context.getString(R.string.switch_text, title(from), title(to)))
        val revert = PendingIntent.getService(
            context, REQ_REVERT,
            Intent(context, TayraVpnService::class.java).setAction(TayraVpnService.ACTION_REVERT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        b.addAction(Notification.Action.Builder(null, context.getString(R.string.switch_revert), revert).build())
        post(ID_SWITCH, NoticeKind.SWITCHED, b)
    }

    /** Возврат на основной вариант (Ф2-5). */
    fun returned(to: Variant) =
        post(ID_SWITCH, NoticeKind.RETURNED, switchBuilder(context.getString(R.string.switch_back_text, title(to))))

    /** «Вернуть» не удался: прежний вариант всё ещё не отвечает. */
    fun revertFailed(target: Variant, current: Variant) = post(
        ID_SWITCH, NoticeKind.REVERT_FAILED,
        switchBuilder(context.getString(R.string.revert_failed_text, title(target), title(current))),
    )

    /** Отказ подключения с кодом: выбранный протокол, выбранное место, ничего не отвечает или другой код. */
    fun failed(code: String, current: Variant?) {
        val text = when (code) {
            AutoCodes.PROTOCOL_NOT_RESPONDING -> context.getString(R.string.failed_protocol, current?.label ?: code)
            AutoCodes.PLACE_NOT_RESPONDING -> context.getString(
                R.string.failed_place, current?.let { it.cityFor(lang).ifEmpty { it.country } } ?: code,
            )
            AutoCodes.NO_WORKING_ENDPOINT -> context.getString(R.string.failed_none)
            // «Подключить» из уведомления или с плитки без разрешения VPN: окно Android показывает только приложение.
            VpnErrorCodes.PERMISSION_DENIED -> context.getString(R.string.failed_permission)
            else -> context.getString(R.string.failed_other, code)
        }
        post(ID_SWITCH, NoticeKind.FAILED, infoBuilder(context.getString(R.string.failed_title), text))
    }

    /**
     * VPN передан другому приложению (onRevoke; AutoStart.kt): не отказ, а состояние — что случилось, что Tayra сама не
     * переподключается, и «Подключить» (служба, ACTION_CONNECT: Android переключит VPN на Tayra, если разрешение уже
     * дано; иначе — уведомление «нужно разрешение», и окно Android покажет приложение). [blocking] — блокировка приложений
     * Tayra нужна («Без интернета», «Блокировать интернет без VPN»): пока VPN у другого приложения, она не действует — это
     * сказано тут же, отдельного уведомления «блокировка не действует» нет.
     */
    fun handedOver(blocking: Boolean) {
        val connect = PendingIntent.getService(
            context, REQ_HANDED_OVER_CONNECT,
            Intent(context, TayraVpnService::class.java).setAction(TayraVpnService.ACTION_CONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val text = context.getString(if (blocking) R.string.handed_over_text_blocking else R.string.handed_over_text)
        val b = infoBuilder(context.getString(R.string.handed_over_title), text)
            .addAction(Notification.Action.Builder(null, context.getString(R.string.action_connect), connect).build())
        post(ID_SWITCH, NoticeKind.HANDED_OVER, b)
    }

    /**
     * «Tayra не подключилась при включении телефона» (BootReceiver, служба; AutoStart.kt): причина по коду
     * [AutoStartCodes] и «Открыть» — нажатие открывает приложение (там «Подключить», окно разрешения, вход).
     */
    fun bootNotConnected(code: String) {
        val text = when (code) {
            AutoStartCodes.OTHER_VPN -> context.getString(R.string.boot_other_vpn)
            AutoStartCodes.NO_PERMISSION -> context.getString(R.string.boot_no_permission)
            AutoStartCodes.SIGNED_OUT -> context.getString(R.string.boot_signed_out)
            AutoStartCodes.NO_FEED -> context.getString(R.string.boot_no_feed)
            else -> context.getString(R.string.boot_start_failed, code)
        }
        val b = infoBuilder(context.getString(R.string.boot_title), text)
            .addAction(
                Notification.Action.Builder(
                    null, context.getString(R.string.action_open), Notices.openApp(context, ID_SWITCH, NoticeKind.BOOT_NOT_CONNECTED),
                ).build(),
            )
        post(ID_SWITCH, NoticeKind.BOOT_NOT_CONNECTED, b)
    }

    /**
     * Новые настройки устройства не применились к работающему VPN (замена туннеля не удалась, VPN остановлен): текст с
     * кодом и кнопка «Подключить» — новое подключение возьмёт ленту с новыми настройками.
     */
    fun settingsFailed(code: String) {
        val connect = PendingIntent.getService(
            context, REQ_SETTINGS_CONNECT,
            Intent(context, TayraVpnService::class.java).setAction(TayraVpnService.ACTION_CONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val b = infoBuilder(context.getString(R.string.settings_failed_title), context.getString(R.string.settings_failed_text, code))
            .addAction(Notification.Action.Builder(null, context.getString(R.string.action_connect), connect).build())
        post(ID_SWITCH, NoticeKind.SETTINGS_FAILED, b)
    }

    // ---------- Когда уведомления уходят (NoticeRules.kt) ----------

    /** Уведомление обновления «Tayra VPN обновлён до X» (AfterUpdate.kt): его шаги — тоже по правилу [settle]. */
    private val update = AfterUpdateNotice(context, log)

    /** Показано «VPN подключается снова после обновления»: итог подключения сообщит оно, а не [failed]. */
    fun updateReconnecting(): Boolean {
        val m = manager ?: return false
        return Notices.active(m, AfterUpdateNotice.ID, log)?.let { Notices.kindOf(it) } == NoticeKind.UPDATE_RECONNECTING
    }

    /**
     * Событие службы [event] (код отказа [code] — для уведомления обновления): каждое показанное информационное
     * уведомление ([INFO_IDS]) — по правилу [NoticeRules.decide]; снятое — строка в журнале с причиной.
     */
    fun settle(event: NoticeEvent, code: String? = null) {
        val m = manager ?: return
        for (id in INFO_IDS) {
            val n = Notices.active(m, id, log) ?: continue
            val kind = Notices.kindOf(n)
            when (val step = NoticeRules.decide(kind, event)) {
                NoticeStep.Keep -> {}
                is NoticeStep.Remove -> {
                    m.cancel(id)
                    log("info", "notification ${kind?.code ?: "without a kind"} (#$id) removed: ${step.reason} (${event.code})")
                }
                NoticeStep.UpdateConnected -> update.connected(n.notification.extras.getString(Notices.EXTRA_VERSION).orEmpty())
                NoticeStep.UpdateFailed ->
                    update.failed(n.notification.extras.getString(Notices.EXTRA_VERSION).orEmpty(), code ?: "unknown")
            }
        }
    }

    /** Пользователь нажал уведомление [id] вида [kindCode] (MainActivity): оно своё дело сделало — снимается. */
    fun opened(id: Int, kindCode: String?) {
        val m = manager ?: return
        if (id !in INFO_IDS) {
            log("warn", "notification #$id opened by the user is not an info notification: ignored")
            return
        }
        val n = Notices.active(m, id, log) ?: return
        val kind = Notices.kindOf(n)
        if (kind?.code != kindCode) {
            log("info", "notification #$id opened by the user was already replaced by ${kind?.code ?: "one without a kind"}: kept")
            return
        }
        m.cancel(id)
        log("info", "notification ${kind?.code} (#$id) removed: opened by the user")
    }

    private fun switchBuilder(text: String): Notification.Builder = infoBuilder(context.getString(R.string.switch_title), text)

    private fun infoBuilder(title: String, text: String): Notification.Builder = Notification.Builder(context, CHANNEL_SWITCH)
        .setSmallIcon(R.drawable.ic_notification)
        .setContentTitle(title)
        .setContentText(text)
        .setStyle(Notification.BigTextStyle().bigText(text))

    /**
     * Показать уведомление [kind] под номером [id] ([Notices.mark]: вид, срок, нажатие). На этом номере было другое —
     * оно заменено, строка в журнале.
     */
    private fun post(id: Int, kind: NoticeKind, b: Notification.Builder) {
        val m = manager ?: return
        if (!m.areNotificationsEnabled()) {
            log("warn", "notifications are off for the app: the ${kind.code} notification is not shown (the app shows the same)")
            return
        }
        Notices.active(m, id, log)?.let { was ->
            log("info", "notification ${Notices.kindOf(was)?.code ?: "without a kind"} (#$id) replaced by ${kind.code}")
        }
        m.notify(id, Notices.mark(context, b, id, kind).build())
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        context, REQ_OPEN,
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    companion object {
        private const val TAG = "TayraVpnNotify"
        const val CHANNEL_STATUS = "vpn_status"
        const val CHANNEL_SWITCH = "vpn_switch"
        const val CHANNEL_BLOCK_QUIET = "vpn_block_quiet"
        const val ID_STATUS = 1
        const val ID_SWITCH = 2
        const val ID_BLOCK = 3

        /** Информационные уведомления — всё, кроме постоянного ([ID_STATUS]): им правило NoticeRules.kt. */
        val INFO_IDS = listOf(ID_SWITCH, ID_BLOCK, AfterUpdateNotice.ID)
        private const val REQ_OPEN = 1
        private const val REQ_REVERT = 2
        private const val REQ_DISCONNECT = 3
        private const val REQ_CONNECT = 4
        private const val REQ_SETTINGS_CONNECT = 5
        private const val REQ_HANDED_OVER_CONNECT = 6
    }
}
