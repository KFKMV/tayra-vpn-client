package com.tayravpn.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.util.Log
import com.tayravpn.app.bridge.FeedSource
import com.tayravpn.app.bridge.FeedState
import com.tayravpn.app.bridge.LeakProtection
import com.tayravpn.app.bridge.VpnEngine
import com.tayravpn.app.bridge.ServiceSettings
import com.tayravpn.app.bridge.VpnHostApi
import com.tayravpn.app.bridge.VpnServiceClient
import com.tayravpn.app.bridge.VpnStatus
import com.tayravpn.app.bridge.VpnStatusListener
import com.tayravpn.app.bridge.VpnBlockReport
import com.tayravpn.app.bridge.VpnSwitch
import com.tayravpn.app.platform.AppLinkListener
import com.tayravpn.app.platform.CabinetHost
import com.tayravpn.app.platform.CabinetHostApi
import com.tayravpn.app.platform.DirectHttpHost
import com.tayravpn.app.platform.DirectHttpHostApi
import com.tayravpn.app.platform.InstallEvents
import com.tayravpn.app.platform.PlatformHost
import com.tayravpn.app.platform.PlatformHostApi
import com.tayravpn.app.platform.UpdateHost
import com.tayravpn.app.platform.UpdateHostApi
import com.tayravpn.app.platform.UiStallListener
import com.tayravpn.app.platform.UpdateInstallListener
import com.tayravpn.app.bridge.FlutterError
import com.tayravpn.app.vpn.Notices
import com.tayravpn.app.vpn.ServiceLog
import com.tayravpn.app.vpn.VpnIpc
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import kotlin.coroutines.resume

class MainActivity : FlutterActivity() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var vpnClient: VpnServiceClient? = null
    private var permissionCallback: ((Boolean) -> Unit)? = null
    private var platformHost: PlatformHost? = null
    private var appLinkListener: AppLinkListener? = null
    private var directHttp: DirectHttpHost? = null
    private var cabinetHost: CabinetHost? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        val listener = VpnStatusListener(messenger)
        val client = VpnServiceClient(
            applicationContext,
            onStatus = { status -> deliver(listener, status) },
            onFeed = { feed -> deliverFeed(listener, feed) },
        )
        vpnClient = client
        VpnHostApi.setUp(messenger, HostApi(client))
        client.bind()
        noticeOpened(intent)
        // Мост «платформа» (pigeons/platform_api.dart): ссылка App Link запуска ждёт, пока интерфейс её заберёт.
        val stallListener = UiStallListener(messenger)
        val host = PlatformHost(applicationContext) { ms -> deliverStall(stallListener, ms) }
        host.rememberLaunch(intent)
        platformHost = host
        // Движок пересоздан, пока активность на экране (onResume уже был): слежение за главным потоком — сразу.
        if (onScreen) host.mainThread.resume()
        appLinkListener = AppLinkListener(messenger)
        PlatformHostApi.setUp(messenger, host)
        // Кабинет в Trusted Web Activity (platform/CabinetHost.kt): запуск из этой активности — в задаче приложения.
        val cabinet = CabinetHost(this)
        cabinetHost = cabinet
        CabinetHostApi.setUp(messenger, cabinet)
        // Обновление приложения (UpdateHostApi): итоги PackageInstaller приходят в InstallResultReceiver и отсюда — во
        // Flutter; окно подтверждения открывается из этой активности.
        UpdateHostApi.setUp(messenger, UpdateHost(applicationContext))
        // Запасной путь API мимо VPN (docs/07, «API мимо VPN»): сеть без VPN отслеживается, пока жив движок.
        val direct = DirectHttpHost(applicationContext)
        directHttp = direct
        DirectHttpHostApi.setUp(messenger, direct)
        val installListener = UpdateInstallListener(messenger)
        InstallEvents.attach(this)
        InstallEvents.listener = { result ->
            scope.launch {
                try {
                    installListener.onInstallResult(result)
                } catch (e: Exception) {
                    // Интерфейс не слушает: итог установки — только в журнале (при успехе процесс и так заменяется).
                    Log.w(TAG, "install result ${result.code} not delivered to Flutter: $e")
                }
            }
        }
    }

    // singleTop: ссылка App Link в работающее приложение приходит сюда, интерфейсу — сразу, а не дошла — заберёт сам.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        noticeOpened(intent)
        val link = platformHost?.rememberLaunch(intent) ?: return
        val listener = appLinkListener ?: return
        scope.launch {
            try {
                listener.onAppLink(link)
                platformHost?.takeLaunchLink()
            } catch (e: Exception) {
                Log.w(TAG, "app link not delivered to Flutter, it stays for takeLaunchLink: $e")
            }
        }
    }

    /**
     * Приложение открыто нажатием информационного уведомления (vpn/Notices.kt, openApp): служба снимает его со строкой
     * в журнале. Android его сам не снимает (без autoCancel), поэтому служба недоступна — оно остаётся до смены
     * состояния или своего срока (строка здесь). Запуск из списка недавних повторяет старый Intent — без сообщения.
     */
    private fun noticeOpened(intent: Intent?) {
        val kind = intent?.getStringExtra(Notices.EXTRA_KIND) ?: return
        val id = intent.getIntExtra(Notices.EXTRA_ID, 0)
        intent.removeExtra(Notices.EXTRA_KIND)
        intent.removeExtra(Notices.EXTRA_ID)
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        val client = vpnClient ?: run {
            Log.w(TAG, "notification $kind (#$id) opened before the vpn service client exists: it stays until its state changes")
            return
        }
        try {
            client.command(VpnIpc.MSG_NOTICE_OPENED, VpnIpc.noticeOpenedData(id, kind))
        } catch (e: FlutterError) {
            Log.w(TAG, "notification $kind (#$id) opened: the vpn service did not take it (${e.code}): it stays until its state changes")
        }
    }

    private var onScreen = false

    // Слежение за главным потоком — только пока активность на экране: в фоне Android может заморозить процесс, и
    // прошедшее время не было бы зависанием.
    override fun onResume() {
        super.onResume()
        onScreen = true
        platformHost?.mainThread?.resume()
    }

    override fun onPause() {
        onScreen = false
        platformHost?.mainThread?.pause()
        super.onPause()
    }

    /** Зависание главного потока — интерфейсу, в его журнал (поток уже свободен: доставка идёт после него). */
    private fun deliverStall(listener: UiStallListener, ms: Long) {
        scope.launch {
            try {
                listener.onMainThreadStall(ms)
            } catch (e: Exception) {
                // Интерфейс не слушает (движок запускается): зависание остаётся только в logcat (строка MainThreadWatch).
                Log.w(TAG, "main thread stall of $ms ms not delivered to Flutter: $e")
            }
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        VpnHostApi.setUp(flutterEngine.dartExecutor.binaryMessenger, null)
        PlatformHostApi.setUp(flutterEngine.dartExecutor.binaryMessenger, null)
        UpdateHostApi.setUp(flutterEngine.dartExecutor.binaryMessenger, null)
        DirectHttpHostApi.setUp(flutterEngine.dartExecutor.binaryMessenger, null)
        CabinetHostApi.setUp(flutterEngine.dartExecutor.binaryMessenger, null)
        cabinetHost?.close()
        cabinetHost = null
        directHttp?.close()
        directHttp = null
        InstallEvents.listener = null
        InstallEvents.attach(null)
        platformHost?.mainThread?.pause()
        platformHost = null
        appLinkListener = null
        vpnClient?.unbind()
        vpnClient = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun deliver(listener: VpnStatusListener, status: VpnStatus) {
        scope.launch {
            try {
                listener.onStatus(status)
            } catch (e: Exception) {
                // Интерфейс ещё не слушает (движок Flutter запускается) — следующее состояние он прочтёт сам: status().
                Log.w(TAG, "vpn status not delivered to Flutter: $e")
            }
        }
    }

    private fun deliverFeed(listener: VpnStatusListener, feed: FeedState) {
        scope.launch {
            try {
                listener.onFeed(feed)
            } catch (e: Exception) {
                // Интерфейс ещё не слушает — ленту он прочтёт сам: feedState().
                Log.w(TAG, "vpn feed not delivered to Flutter: $e")
            }
        }
    }

    /**
     * Android 13+: разрешение на уведомления — для уведомлений о переключениях «Авто» (с причиной и «Вернуть»).
     * Спрашивается вместе с разрешением VPN; отказ VPN не мешает: переход виден и в приложении (строка в журнале).
     */
    private fun askNotifications() {
        if (Build.VERSION.SDK_INT < 33) return
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        if (requestCode != REQUEST_NOTIFICATIONS) {
            super.onRequestPermissionsResult(requestCode, permissions, grantResults)
            return
        }
        val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
        if (granted) {
            Log.i(TAG, "notifications allowed by the user")
        } else {
            Log.w(TAG, "notifications denied by the user: switch notifications are not shown (the app shows switches)")
        }
    }

    // FlutterActivity — не ComponentActivity: Activity Result API здесь нет, ответ системы приходит сюда.
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != REQUEST_VPN_PERMISSION) {
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        val cb = permissionCallback
        permissionCallback = null
        if (cb == null) {
            Log.w(TAG, "vpn permission result without a pending request ignored")
            return
        }
        cb(resultCode == RESULT_OK)
    }

    private inner class HostApi(private val client: VpnServiceClient) : VpnHostApi {
        override suspend fun requestPermission(): Boolean {
            val granted = vpnPermission()
            if (granted) askNotifications()
            return granted
        }

        // Тот же вызов, что в vpnPermission(): Intent есть — системное окно разрешения ещё будет показано.
        override fun vpnPermissionNeeded(): Boolean {
            val needed = VpnService.prepare(this@MainActivity) != null
            Log.i(TAG, "vpn permission ${if (needed) "is needed: the system dialog will be shown" else "is granted"}")
            return needed
        }

        private suspend fun vpnPermission(): Boolean {
            val intent = VpnService.prepare(this@MainActivity) ?: return true
            if (permissionCallback != null) {
                Log.w(TAG, "vpn permission request already in progress")
                return false
            }
            return suspendCancellableCoroutine { cont ->
                permissionCallback = { granted ->
                    Log.i(TAG, "vpn permission ${if (granted) "granted" else "denied"} by the user")
                    cont.resume(granted)
                }
                cont.invokeOnCancellation { permissionCallback = null }
                startActivityForResult(intent, REQUEST_VPN_PERMISSION)
            }
        }

        override fun setFeedSource(source: FeedSource) = client.setFeedSource(source)

        override fun clearFeedSource() = client.command(VpnIpc.MSG_CLEAR_SOURCE)

        override suspend fun refreshFeed(): FeedState = suspendCancellableCoroutine { cont ->
            client.refreshFeed { r -> if (cont.isActive) cont.resumeWith(r) }
        }

        override suspend fun handFeed(body: ByteArray, etag: String?): FeedState = suspendCancellableCoroutine { cont ->
            client.handFeed(body, etag) { r -> if (cont.isActive) cont.resumeWith(r) }
        }

        override fun recordConnectFailure(code: String) =
            client.command(VpnIpc.MSG_CONNECT_FAILED, VpnIpc.connectFailedData(code))

        override fun feedState(): FeedState = client.feed

        override fun connect() = client.command(VpnIpc.MSG_CONNECT)

        override fun disconnect() = client.command(VpnIpc.MSG_DISCONNECT)

        override fun status(): VpnStatus = client.status

        override fun probeAll() = client.command(VpnIpc.MSG_PROBE_ALL)

        override fun revert() = client.command(VpnIpc.MSG_REVERT)

        override suspend fun switchLog(): List<VpnSwitch> = suspendCancellableCoroutine { cont ->
            client.switchLog { r -> if (cont.isActive) cont.resumeWith(r) }
        }

        override suspend fun serviceLog(retentionDays: Long): List<String> {
            // «Не хранить» (0): журнал только в памяти процесса :vpn — у самой службы (VpnIpc.MSG_SERVICE_LOG).
            if (retentionDays == 0L) {
                return suspendCancellableCoroutine { cont -> client.serviceLog { r -> if (cont.isActive) cont.resumeWith(r) } }
            }
            return serviceLogFile(retentionDays)
        }

        /** Журнал службы из её файла (срок в днях): виден и когда служба не отвечает. */
        private suspend fun serviceLogFile(retentionDays: Long): List<String> = withContext(Dispatchers.IO) {
            if (retentionDays < 1) throw FlutterError("service_log_unreadable", "retention $retentionDays day(s) is not valid")
            try {
                ServiceLog.readTail(File(applicationContext.noBackupFilesDir, "vpn"), retentionDays.toInt())
            } catch (e: IOException) {
                Log.e(TAG, "service log is not readable: $e")
                throw FlutterError("service_log_unreadable", "service log is not readable: ${e.message}")
            }
        }

        override suspend fun wgPublicKey(rotate: Boolean): String = suspendCancellableCoroutine { cont ->
            client.wgPublicKey(rotate) { r -> if (cont.isActive) cont.resumeWith(r) }
        }

        override suspend fun blockReports(): List<VpnBlockReport> = suspendCancellableCoroutine { cont ->
            client.blockReports { r -> if (cont.isActive) cont.resumeWith(r) }
        }

        override fun ackBlockReports(reportIds: List<String>) = client.ackBlockReports(reportIds)

        override fun setServiceSettings(settings: ServiceSettings) = client.setServiceSettings(settings)

        override suspend fun leakProtection(): LeakProtection = suspendCancellableCoroutine { cont ->
            client.leakProtection { r -> if (cont.isActive) cont.resumeWith(r) }
        }

        override suspend fun engines(): List<VpnEngine> = suspendCancellableCoroutine { cont ->
            client.engines { r -> if (cont.isActive) cont.resumeWith(r) }
        }
    }

    private companion object {
        const val TAG = "TayraMain"
        const val REQUEST_VPN_PERMISSION = 7001
        const val REQUEST_NOTIFICATIONS = 7002
    }
}
