package com.tayravpn.app.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import java.io.File

/**
 * Блокировка приложений без интерфейса (AppBlock.kt): после перезагрузки (BootReceiver) и обновления приложения
 * (PackageReplacedReceiver) служба поднимается с [TayraVpnService.ACTION_BLOCK], если отметка [BlockMarker] говорит, что
 * блокировка нужна. Лента зашифрована и читается в службе — приёмнику хватает отметки. Нет разрешения VPN, VPN передан
 * другому приложению ([backgroundClaim], AutoStart.kt) или запуск службы запрещён — строка в журнале службы (блокировки
 * до открытия приложения нет).
 */
object BlockStart {
    fun markerFile(context: Context): File = File(context.noBackupFilesDir, "vpn/block.json")

    /** Нужна ли блокировка по отметке (нет файла или испорчен — нет, со строкой в журнале). */
    fun wanted(context: Context, say: (String, String) -> Unit): Boolean = BlockMarker(PlainFile(markerFile(context)), say).wanted()

    /**
     * Поднять службу для блокировки, если она нужна; [why] — для журнала. Пока VPN передан другому приложению или его
     * VPN работает, `VpnService.prepare` не зовётся: он забрал бы VPN у того приложения (AutoStart.kt).
     */
    fun startIfWanted(context: Context, why: String, say: (String, String) -> Unit) {
        if (!wanted(context, say)) return
        val handedOver = HandOverMark(PlainFile(HandOverMark.file(context)), say).at() != null
        val claim = backgroundClaim(handedOver, if (handedOver) null else otherVpnActive(context, say))
        if (!claim.allowed) {
            say("warn", "app blocking after $why: ${claim.why}: not blocked")
            return
        }
        if (VpnService.prepare(context) != null) {
            say("warn", "app blocking after $why: no vpn permission (or another vpn is chosen): not blocked until the app is opened")
            return
        }
        start(context, TayraVpnService.ACTION_BLOCK, "app blocking after $why", say)
    }

    /**
     * Запустить службу переднего плана с [action] ([what] — для журнала). Отказ Android — false и строка `error`:
     * ForegroundServiceStartNotAllowedException (Android 12+) — подкласс IllegalStateException; SecurityException — тип
     * службы не разрешён.
     */
    fun start(context: Context, action: String, what: String, say: (String, String) -> Unit): Boolean = try {
        context.startForegroundService(Intent(context, TayraVpnService::class.java).setAction(action))
        say("info", "$what: the vpn service is started")
        true
    } catch (e: Exception) {
        say("error", "$what: the vpn service did not start (${e.javaClass.simpleName})")
        false
    }
}

/**
 * Телефон загрузился (BOOT_COMPLETED; манифест: процесс :vpn, exported — нужен системе для этого broadcast). Always-on
 * VPN система поднимает сама (SERVICE_INTERFACE); здесь — «Подключаться при включении телефона» (`connect_on_boot`,
 * AutoStart.kt) и блокировка приложений без VPN.
 *
 * Запуск службы переднего плана из BOOT_COMPLETED: Android 12+ разрешает его этим broadcast (исключение из запрета
 * запуска из фона), а Android 15 запрещает из него только типы dataSync, camera, mediaPlayback, phoneCall,
 * mediaProjection и microphone — у службы тип systemExempted (как у блокировки после перезагрузки, тот же путь
 * [BlockStart.start]). Отказ — строка в журнале и уведомление «Tayra не подключилась при включении телефона».
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val log = ServiceLog.shared(File(context.noBackupFilesDir, "vpn"))
        fun say(level: String, m: String) {
            if (level == "error" || level == "warn") Log.w(TAG, m) else Log.i(TAG, m)
            log.write(level, TAG, m)
        }
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) {
            say("warn", "boot receiver: unexpected action ${intent.action}: ignored")
            return
        }
        // После перезагрузки VPN ни у кого нет: передача до неё больше не действует (чужой VPN, поднятый раньше нас, —
        // проверка otherVpnActive ниже).
        HandOverMark(PlainFile(HandOverMark.file(context)), ::say).clear("a reboot: no app holds the vpn after it")
        val settings = ServiceSettingsStore(PlainFile(File(context.noBackupFilesDir, "vpn/settings.json")), ::say).load()
        val d = bootDecision(
            connectOnBoot = settings.connectOnBoot,
            blockWanted = BlockStart.wanted(context, ::say),
            serviceRunning = TayraVpnService.live() != null,
            otherVpn = { otherVpnActive(context, ::say) },
            permitted = { VpnService.prepare(context) == null },
        )
        say(if (d.code != null) "warn" else "info", "after a reboot: ${d.why}${d.code?.let { " ($it)" } ?: ""}")
        val notice = { code: String -> VpnNotifications(context, { settings.blockNotice }, ::say).bootNotConnected(code) }
        when (d.step) {
            BootStep.CONNECT -> if (!BlockStart.start(context, TayraVpnService.ACTION_CONNECT_ON_BOOT, "connect on boot", ::say)) {
                notice(AutoStartCodes.START_FAILED)
            }
            BootStep.BLOCK -> BlockStart.start(context, TayraVpnService.ACTION_BLOCK, "app blocking after a reboot", ::say)
            BootStep.NONE -> d.code?.let { notice(it) }
        }
    }

    private companion object {
        const val TAG = "TayraBoot"
    }
}
