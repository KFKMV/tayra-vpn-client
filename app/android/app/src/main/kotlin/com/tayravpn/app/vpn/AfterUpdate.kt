package com.tayravpn.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import com.tayravpn.app.R
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * Отметка обновления (docs/07-configuration.md, «После установки обновления»): перед установкой APK интерфейс
 * (UpdateHost.installApk) записывает, какая версия ставит обновление, когда и поднять ли после него VPN
 * ([reconnectVpn] — VPN был включён и настройка `update_reconnect_vpn` включена). Её читает и удаляет
 * [PackageReplacedReceiver] уже в новой версии. Файл — `noBackupFilesDir/update/pending.json` (не в резервной копии,
 * docs/03): процессы старой и новой версии разные, SharedPreferences между ними не нужны.
 */
data class UpdateMarker(val reconnectVpn: Boolean, val fromVersionCode: Long, val savedAtMs: Long) {
    fun toJson(): String = JSONObject()
        .put("reconnect_vpn", reconnectVpn)
        .put("from_version_code", fromVersionCode)
        .put("saved_at_ms", savedAtMs)
        .toString()

    companion object {
        /**
         * Отметка старше суток не действует (строка в журнале): установка тогда не прошла, а итог не дошёл (процесс
         * убит) — VPN не должен подняться сам при следующем, уже не нашем, обновлении через несколько дней.
         */
        const val MAX_AGE_MS = 24L * 60 * 60 * 1000

        /** Разбор файла; неверный — null с причиной в [problem]. */
        fun parse(text: String, problem: (String) -> Unit): UpdateMarker? = try {
            val o = JSONObject(text)
            UpdateMarker(o.getBoolean("reconnect_vpn"), o.getLong("from_version_code"), o.getLong("saved_at_ms"))
        } catch (e: JSONException) {
            problem("update marker is damaged: ${e.message}")
            null
        }

        fun file(context: Context): File = File(context.noBackupFilesDir, "update/pending.json")

        /** Записать перед установкой. Не записалась — IOException вызывающему: установка не начинается. */
        fun save(context: Context, m: UpdateMarker) {
            val f = file(context)
            f.parentFile?.let { if (!it.isDirectory && !it.mkdirs()) throw IOException("cannot create ${it.name}") }
            val tmp = File(f.parentFile, "${f.name}.tmp")
            tmp.writeText(m.toJson())
            if (!tmp.renameTo(f)) throw IOException("cannot rename the update marker")
        }

        /** Удалить (установка не удалась). Удаление не вышло — строка в журнале. */
        fun clear(context: Context, why: String) {
            val f = file(context)
            if (!f.exists()) return
            if (f.delete()) {
                Log.i(TAG, "update marker removed: $why")
            } else {
                Log.e(TAG, "update marker is not removed ($why): the next update may reconnect the vpn by it")
            }
        }

        /** Прочитать и удалить (новая версия после установки). Нет файла — null. */
        fun take(context: Context, problem: (String) -> Unit): UpdateMarker? {
            val f = file(context)
            if (!f.exists()) return null
            val text = try {
                f.readText()
            } catch (e: IOException) {
                problem("update marker is not readable: ${e.message}")
                null
            }
            if (!f.delete()) problem("update marker is not removed after reading")
            return text?.let { parse(it, problem) }
        }

        private const val TAG = "TayraUpdate"
    }
}

/** Что делать после установки обновления — чистое правило ([AfterUpdate.decide]), проверяется JVM-тестами. */
enum class AfterUpdateAction {
    /** Поднять VPN (служба, [TayraVpnService.ACTION_RESTORE_AFTER_UPDATE]) и сказать об этом в уведомлении. */
    RECONNECT,

    /** VPN перед установкой был выключен или настройка `update_reconnect_vpn` выключена: VPN остаётся выключенным. */
    STAY_OFF,

    /** Поднять надо, но разрешения VPN нет (VpnService.prepare != null): уведомление просит открыть приложение. */
    NEEDS_PERMISSION,

    /** Отметки нет, она испорчена, старше [UpdateMarker.MAX_AGE_MS] или не от более старой версии: VPN не трогаем. */
    UNKNOWN,
}

object AfterUpdate {
    /**
     * [vpnPermitted] — `VpnService.prepare(context) == null`; зовётся только когда VPN действительно поднимать (отметка
     * свежая и VPN перед установкой был включён): `prepare` при VPN другого приложения забирает его (AutoStart.kt), и
     * обновление Tayra не должно выключать чужой VPN, если наш перед ним был выключен.
     */
    fun decide(m: UpdateMarker?, currentVersionCode: Long, nowMs: Long, vpnPermitted: () -> Boolean): AfterUpdateAction = when {
        m == null -> AfterUpdateAction.UNKNOWN
        m.fromVersionCode >= currentVersionCode -> AfterUpdateAction.UNKNOWN
        nowMs - m.savedAtMs > UpdateMarker.MAX_AGE_MS || nowMs < m.savedAtMs -> AfterUpdateAction.UNKNOWN
        !m.reconnectVpn -> AfterUpdateAction.STAY_OFF
        !vpnPermitted() -> AfterUpdateAction.NEEDS_PERMISSION
        else -> AfterUpdateAction.RECONNECT
    }

    /** Строка журнала о решении (без адресов и ключей). */
    fun describe(m: UpdateMarker?, currentVersionCode: Long, nowMs: Long, a: AfterUpdateAction): String = when (a) {
        AfterUpdateAction.RECONNECT -> "the vpn was on before the update: reconnecting with the saved feed"
        AfterUpdateAction.STAY_OFF -> "the vpn stays off (it was off before the update or update_reconnect_vpn is off)"
        AfterUpdateAction.NEEDS_PERMISSION -> "the vpn was on before the update, but the vpn permission is gone: not reconnecting"
        AfterUpdateAction.UNKNOWN -> when {
            m == null -> "no update marker (installed outside the app, by an older version or the marker is damaged): the vpn is not touched"
            m.fromVersionCode >= currentVersionCode ->
                "the update marker is from build ${m.fromVersionCode}, not older than $currentVersionCode: ignored"
            else -> "the update marker is ${(nowMs - m.savedAtMs) / 1000} s old (limit ${UpdateMarker.MAX_AGE_MS / 1000} s): ignored"
        }
    }
}

/**
 * Приложение заменено новой версией (ACTION_MY_PACKAGE_REPLACED; манифест: процесс :vpn, exported=false — шлёт только
 * система). Android после установки закрывает приложение и сам его не открывает, а запуск Activity из фона с Android 10
 * запрещён — поэтому экран не открывается: уведомление «Tayra VPN обновлён до X» открывает приложение по нажатию.
 * Если перед установкой VPN был включён ([UpdateMarker]) — служба поднимает его снова: запуск службы переднего плана из
 * этого broadcast разрешён и на Android 12–15 (MY_PACKAGE_REPLACED — в списке исключений из запрета запуска из фона;
 * тип systemExempted в ограничения BOOT_COMPLETED Android 15 не входит). Отказ запуска — строка в журнале и уведомление
 * без «VPN подключается». Всё — в журнал службы (`service.log`), его видит выгрузка для поддержки.
 */
class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val log = ServiceLog.shared(File(context.noBackupFilesDir, "vpn"))
        fun say(level: String, m: String) {
            if (level == "error" || level == "warn") Log.w(TAG, m) else Log.i(TAG, m)
            log.write(level, TAG, m)
        }
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            say("warn", "app update receiver: unexpected action ${intent.action}: ignored")
            return
        }
        val (versionName, versionCode) = try {
            val p = context.packageManager.getPackageInfo(context.packageName, 0)
            p.versionName.orEmpty() to p.longVersionCode
        } catch (e: PackageManager.NameNotFoundException) {
            say("error", "app update: own package info is not readable")
            "" to 0L
        }
        val marker = UpdateMarker.take(context) { say("warn", it) }
        val now = System.currentTimeMillis()
        var action = AfterUpdate.decide(marker, versionCode, now) { VpnService.prepare(context) == null }
        say("info", "app updated to $versionName ($versionCode)${marker?.let { " from build ${it.fromVersionCode}" } ?: ""}: " +
            AfterUpdate.describe(marker, versionCode, now, action))
        if (action == AfterUpdateAction.RECONNECT) {
            try {
                context.startForegroundService(
                    Intent(context, TayraVpnService::class.java).setAction(TayraVpnService.ACTION_RESTORE_AFTER_UPDATE),
                )
            } catch (e: Exception) {
                // ForegroundServiceStartNotAllowedException (Android 12+) — подкласс IllegalStateException; SecurityException —
                // тип службы не разрешён. VPN остаётся выключенным, уведомление — без «подключается».
                say("error", "app update: the vpn service did not start (${e.javaClass.simpleName}): the vpn stays off")
                action = AfterUpdateAction.STAY_OFF
            }
        }
        // VPN после обновления не поднимается, а блокировка приложений нужна — служба поднимается для неё (AppBlock.kt).
        if (action != AfterUpdateAction.RECONNECT) BlockStart.startIfWanted(context, "the app update", ::say)
        AfterUpdateNotice(context) { level, m -> say(level, m) }.show(versionName, action)
    }

    private companion object {
        const val TAG = "TayraUpdate"
    }
}

/**
 * Уведомление «Tayra VPN обновлён до X» (канал «Обновления приложения»): нажатие открывает приложение. Отражает
 * текущее состояние или уходит (NoticeRules.kt): «VPN подключается снова» служба меняет на «VPN снова подключён» (с
 * коротким сроком) или «VPN не подключился снова (код)» с «Открыть»; выключили VPN до подключения — снимается. Каждый
 * показ, замена и снятие — строка в журнале службы ([say]).
 */
class AfterUpdateNotice(private val context: Context, private val say: (String, String) -> Unit) {
    private val manager: NotificationManager? = context.getSystemService(NotificationManager::class.java)

    /** Первый показ (PackageReplacedReceiver): текст по решению [action]. */
    fun show(versionName: String, action: AfterUpdateAction) {
        val kind = when (action) {
            AfterUpdateAction.RECONNECT -> NoticeKind.UPDATE_RECONNECTING
            AfterUpdateAction.NEEDS_PERMISSION -> NoticeKind.UPDATE_PERMISSION
            AfterUpdateAction.STAY_OFF, AfterUpdateAction.UNKNOWN -> NoticeKind.UPDATE_OPEN
        }
        val text = context.getString(
            when (kind) {
                NoticeKind.UPDATE_RECONNECTING -> R.string.app_updated_reconnecting
                NoticeKind.UPDATE_PERMISSION -> R.string.app_updated_permission
                else -> R.string.app_updated_open
            },
        )
        post(versionName, kind, text, "shown (${action.name.lowercase()})")
    }

    /** Служба дошла до «подключено»: «VPN снова подключён», уходит само через [NoticeRules.UPDATE_CONNECTED_TIMEOUT_MS]. */
    fun connected(versionName: String) = post(
        versionName, NoticeKind.UPDATE_CONNECTED, context.getString(R.string.app_updated_connected),
        "changed: the vpn is connected again (removed in ${NoticeRules.UPDATE_CONNECTED_TIMEOUT_MS / 1000} s)",
    )

    /** Подключение после обновления не удалось ([code]): текст с кодом и «Открыть». */
    fun failed(versionName: String, code: String) = post(
        versionName, NoticeKind.UPDATE_FAILED, context.getString(R.string.app_updated_failed, code),
        "changed: the vpn did not connect again ($code)",
    )

    private fun post(versionName: String, kind: NoticeKind, text: String, what: String) {
        val m = manager
        if (m == null) {
            say("error", "app update: no notification manager: the update notification is not shown")
            return
        }
        m.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.channel_app_update), NotificationManager.IMPORTANCE_DEFAULT),
        )
        if (!m.areNotificationsEnabled()) {
            say("warn", "app update: notifications are off for the app: the update notification is not shown")
            return
        }
        val b = Notification.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.app_updated_title, versionName))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
        Notices.mark(context, b, ID, kind, Bundle().apply { putString(Notices.EXTRA_VERSION, versionName) })
        if (kind == NoticeKind.UPDATE_FAILED) {
            b.addAction(
                Notification.Action.Builder(null, context.getString(R.string.action_open), Notices.openApp(context, ID, kind)).build(),
            )
        }
        try {
            m.notify(ID, b.build())
            say("info", "app update: the notification \"updated to $versionName\" is $what")
        } catch (e: SecurityException) {
            say("error", "app update: the notification is not allowed: ${e.message}")
        }
    }

    companion object {
        const val CHANNEL = "app_update"

        /**
         * Свой номер: до 27.10.2026 был 3 — тот же, что у «Блокировка приложений не действует» (VpnNotifications.ID_BLOCK),
         * и одно уведомление заменяло другое.
         */
        const val ID = 4
    }
}
