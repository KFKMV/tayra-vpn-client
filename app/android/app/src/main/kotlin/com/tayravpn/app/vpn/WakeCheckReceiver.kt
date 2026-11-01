package com.tayravpn.app.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import java.io.File

/**
 * Будильник «Проверять подключение во сне» (TayraVpnService.scheduleWakeAlarm, PowerPolicy.kt). Приёмник, а не
 * PendingIntent службы: пока идёт onReceive, Android держит WakeLock будильника, и служба успевает взять свой
 * (с пределом). В процессе :vpn, не экспортируется: шлёт только AlarmManager по нашему PendingIntent.
 */
class WakeCheckReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != TayraVpnService.ACTION_WAKE_CHECK) {
            Log.w(TAG, "unexpected broadcast ${intent.action} ignored")
            return
        }
        val service = TayraVpnService.live()
        if (service == null) {
            // Службы нет — VPN не работает, проверять нечего; будильник больше не ставится (его ставит служба).
            val m = "wake alarm without a running vpn service: ignored"
            Log.w(TAG, m)
            ServiceLog.shared(File(context.noBackupFilesDir, "vpn")).write("warn", TAG, m)
            return
        }
        service.onWakeAlarm()
    }

    private companion object {
        const val TAG = "TayraWake"
    }
}
