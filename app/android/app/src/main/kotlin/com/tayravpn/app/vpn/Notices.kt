package com.tayravpn.app.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.service.notification.StatusBarNotification
import android.util.Log
import com.tayravpn.app.MainActivity
import java.io.File

/**
 * Общее у информационных уведомлений службы и обновления (правила — NoticeRules.kt; docs/07, «Уведомления: когда они
 * уходят»):
 *
 * - вид и время показа — в extras ([EXTRA_KIND], [EXTRA_POSTED_AT]): по ним служба находит показанное уведомление
 *   (`activeNotifications`) и решает, снять ли его;
 * - срок — `setTimeoutAfter` по [NoticeRules.timeoutMs] (у уведомлений, отражающих состояние, срока нет);
 * - нажатие открывает приложение с видом и номером уведомления ([openApp]): MainActivity сообщает службе
 *   (VpnIpc.MSG_NOTICE_OPENED), служба снимает его со строкой в журнале. Само Android его не снимает (без autoCancel):
 *   иначе снятие прошло бы мимо журнала;
 * - снятие самим Android (срок вышел, пользователь смахнул) — [NoticeGoneReceiver] по deleteIntent, строка в журнале.
 *   Снятие и замена самим приложением deleteIntent не вызывают — их пишет тот, кто снимает.
 */
object Notices {
    const val EXTRA_KIND = "com.tayravpn.app.notice.KIND"
    const val EXTRA_ID = "com.tayravpn.app.notice.ID"
    const val EXTRA_POSTED_AT = "com.tayravpn.app.notice.POSTED_AT"
    const val EXTRA_VERSION = "com.tayravpn.app.notice.VERSION"

    /** Коды PendingIntent: свой у каждого вида — иначе FLAG_UPDATE_CURRENT переписал бы extras чужого уведомления. */
    private const val REQ_OPEN_BASE = 100
    private const val REQ_GONE_BASE = 200

    /** Отметить [b] как уведомление [kind] с номером [id]: extras, срок, нажатие и deleteIntent. */
    fun mark(context: Context, b: Notification.Builder, id: Int, kind: NoticeKind, extras: Bundle? = null): Notification.Builder {
        val now = System.currentTimeMillis()
        b.addExtras(
            Bundle().apply {
                extras?.let { putAll(it) }
                putString(EXTRA_KIND, kind.code)
                putLong(EXTRA_POSTED_AT, now)
            },
        )
        NoticeRules.timeoutMs(kind)?.let { b.setTimeoutAfter(it) }
        b.setContentIntent(openApp(context, id, kind))
        b.setDeleteIntent(
            PendingIntent.getBroadcast(
                context, REQ_GONE_BASE + kind.ordinal,
                Intent(context, NoticeGoneReceiver::class.java)
                    .putExtra(EXTRA_ID, id).putExtra(EXTRA_KIND, kind.code).putExtra(EXTRA_POSTED_AT, now),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            ),
        )
        return b
    }

    /** Открыть приложение; MainActivity передаст службе, какое уведомление нажато (VpnIpc.noticeOpenedData). */
    fun openApp(context: Context, id: Int, kind: NoticeKind): PendingIntent = PendingIntent.getActivity(
        context, REQ_OPEN_BASE + kind.ordinal,
        Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra(EXTRA_ID, id).putExtra(EXTRA_KIND, kind.code),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    fun kindOf(n: StatusBarNotification): NoticeKind? = NoticeKind.of(n.notification.extras.getString(EXTRA_KIND))

    /** Показанные уведомления приложения с номером [id] (без тега). Не прочитать — пусто со строкой в журнале. */
    fun active(manager: NotificationManager, id: Int, log: LogSink): StatusBarNotification? = try {
        manager.activeNotifications.firstOrNull { it.id == id && it.tag == null }
    } catch (e: RuntimeException) {
        log("warn", "notifications: the shown notifications are not readable (${e.javaClass.simpleName}): nothing is removed")
        null
    }
}

/**
 * Android снял информационное уведомление сам (deleteIntent, [Notices.mark]): вышел срок или пользователь смахнул.
 * Процесс `:vpn` (манифест, exported=false — шлёт только система по нашему PendingIntent): строка — в журнал службы.
 */
class NoticeGoneReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val kind = NoticeKind.of(intent.getStringExtra(Notices.EXTRA_KIND))
        val timeout = kind?.let { NoticeRules.timeoutMs(it) }
        val reason = NoticeRules.goneReason(intent.getLongExtra(Notices.EXTRA_POSTED_AT, 0), timeout, System.currentTimeMillis())
        val m = "notification ${kind?.code ?: "of an unknown kind"} (#${intent.getIntExtra(Notices.EXTRA_ID, 0)}) is gone: $reason"
        Log.i(TAG, m)
        ServiceLog.shared(File(context.noBackupFilesDir, "vpn")).write("info", TAG, m)
    }

    private companion object {
        const val TAG = "TayraNotice"
    }
}
