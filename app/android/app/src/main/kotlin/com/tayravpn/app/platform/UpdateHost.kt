package com.tayravpn.app.platform

import android.annotation.SuppressLint
import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log
import com.tayravpn.app.vpn.UpdateMarker
import java.io.File
import java.io.IOException
import java.lang.ref.WeakReference
import java.security.MessageDigest

/**
 * Мост обновления (pigeons/platform_api.dart, `UpdateHostApi`): ABI устройства, папка загрузок в кэше, сверка APK
 * через PackageManager и установка через сессию PackageInstaller (docs/07-configuration.md, «Обновления»). Решения —
 * у интерфейса (lib/src/update/): здесь только то, что умеет Android, с кодами ошибок docs/05-errors.md.
 */
class UpdateHost(private val context: Context) : UpdateHostApi {
    private val dir: File get() = File(context.cacheDir, UPDATE_DIR)

    override fun deviceAbis(): List<String> = Build.SUPPORTED_ABIS.toList()

    override fun updateDir(): String {
        val d = dir
        if (!d.isDirectory && !d.mkdirs()) {
            Log.e(TAG, "update folder is not created")
            throw FlutterError("update_storage_failed", "update folder is not created", null)
        }
        return d.absolutePath
    }

    // Сертификаты — apkContentsSigners: текущие подписанты содержимого APK, то же, что печатает
    // `apksigner verify --print-certs` (signing_cert_sha256 списка). Ротацию ключа (proof-of-rotation) мы не используем;
    // она потребовала бы сверять signingCertificateHistory — это решение к смене ключа APK.
    override fun inspectApk(path: String): ApkInspection {
        val file = ownFile(path)
        val pm = context.packageManager
        val archive = archiveInfo(pm, file.absolutePath)
        if (archive == null) {
            Log.w(TAG, "the downloaded file is not an APK Android can read")
            throw FlutterError("update_apk_invalid", "PackageManager cannot read the downloaded APK", null)
        }
        val own = try {
            ownInfo(pm)
        } catch (e: PackageManager.NameNotFoundException) {
            throw FlutterError("update_apk_invalid", "own package info is not readable", null)
        }
        return ApkInspection(
            packageName = archive.packageName.orEmpty(),
            versionName = archive.versionName.orEmpty(),
            versionCode = archive.longVersionCode,
            certSha256 = certs(archive.signingInfo),
            installedPackage = own.packageName,
            installedVersionCode = own.longVersionCode,
            installedCertSha256 = certs(own.signingInfo),
        )
    }

    override fun canInstallPackages(): Boolean = context.packageManager.canRequestPackageInstalls()

    override fun openInstallSettings() {
        val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(intent)
        } catch (e: Exception) {
            Log.e(TAG, "unknown app sources settings did not open: ${e.javaClass.simpleName}")
            throw FlutterError("update_settings_unavailable", "settings did not open: ${e.javaClass.simpleName}", null)
        }
    }

    /**
     * Сессия PackageInstaller: APK пишется в сессию и фиксируется, итог приходит в [InstallResultReceiver] по
     * PendingIntent. С Android 12 — USER_ACTION_NOT_REQUIRED: без окна подтверждения Android обновит приложение, только
     * если установщик записи — само приложение (иначе, например после установки из браузера, окно будет всё равно).
     *
     * До сессии — отметка обновления ([UpdateMarker]): своя сборка и [reconnectVpn]; по ней новая версия
     * (PackageReplacedReceiver) поднимает VPN. Отметку не записать — установки нет (`update_storage_failed`): иначе VPN
     * после обновления молча остался бы выключенным. Сессия не зафиксирована — отметка удаляется.
     */
    override fun installApk(path: String, reconnectVpn: Boolean): Long {
        val file = ownFile(path)
        val own = try {
            ownInfo(context.packageManager).longVersionCode
        } catch (e: PackageManager.NameNotFoundException) {
            throw FlutterError("update_install_failed", "own package info is not readable", null)
        }
        try {
            UpdateMarker.save(context, UpdateMarker(reconnectVpn, own, System.currentTimeMillis()))
        } catch (e: IOException) {
            Log.e(TAG, "update marker is not written: ${e.message}")
            throw FlutterError("update_storage_failed", "update marker is not written: ${e.message}", null)
        }
        Log.i(TAG, "update marker written: build $own, reconnect_vpn=$reconnectVpn")
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(file.length())
            setInstallReason(PackageManager.INSTALL_REASON_USER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }
        val id = try {
            installer.createSession(params)
        } catch (e: IOException) {
            Log.e(TAG, "install session is not created: ${e.message}")
            UpdateMarker.clear(context, "the install session is not created")
            throw FlutterError("update_install_failed", "install session is not created: ${e.message}", null)
        }
        try {
            installer.openSession(id).use { session ->
                file.inputStream().use { input ->
                    session.openWrite("base.apk", 0, file.length()).use { out ->
                        input.copyTo(out)
                        session.fsync(out)
                    }
                }
                // Явный компонент: с FLAG_MUTABLE (система дописывает итог) Android 14 требует явный Intent.
                val result = Intent(context, InstallResultReceiver::class.java).setAction(ACTION_INSTALL_RESULT)
                val pending = PendingIntent.getBroadcast(
                    context, id, result, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )
                session.commit(pending.intentSender)
            }
        } catch (e: Exception) {
            installer.abandonSession(id)
            UpdateMarker.clear(context, "the install session failed before commit")
            Log.e(TAG, "install session $id failed before commit: ${e.javaClass.simpleName}: ${e.message}")
            throw FlutterError("update_install_failed", "install session failed: ${e.javaClass.simpleName}", null)
        }
        Log.i(TAG, "install session $id committed (${file.length()} bytes)")
        return id.toLong()
    }

    /** Ставится и сверяется только файл из папки загрузок: интерфейс не может подсунуть чужой путь. */
    private fun ownFile(path: String): File {
        val file = File(path).canonicalFile
        val root = dir.canonicalFile
        if (file.parentFile != root || !file.isFile) {
            Log.w(TAG, "update file is not in the update folder or missing")
            throw FlutterError("update_apk_invalid", "the file is not a download of the update folder", null)
        }
        return file
    }

    @Suppress("DEPRECATION")
    private fun archiveInfo(pm: PackageManager, path: String): PackageInfo? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNING_CERTIFICATES)
        }

    @Suppress("DEPRECATION")
    private fun ownInfo(pm: PackageManager): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        }

    private fun certs(info: SigningInfo?): List<String> =
        info?.apkContentsSigners?.map { CertDigest.sha256Hex(it.toByteArray()) } ?: emptyList()

    companion object {
        private const val TAG = "TayraUpdate"
        const val UPDATE_DIR = "updates"
        const val ACTION_INSTALL_RESULT = "com.tayravpn.app.UPDATE_INSTALL_RESULT"
    }
}

/**
 * Итог сессии PackageInstaller (манифест, exported=false: шлёт только система по нашему PendingIntent). Окно
 * подтверждения (STATUS_PENDING_USER_ACTION) открывается из активности, если она есть; итог — интерфейсу
 * ([InstallEvents]), а без него — только строка в журнале.
 */
class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val session = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        var code = InstallStatus.codeOf(status, Build.MANUFACTURER, Build.VERSION.SDK_INT, message)
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            val confirm = confirmIntent(intent)
            if (confirm == null) {
                Log.e(TAG, "install session $session asks for confirmation without an intent")
                code = "update_install_failed"
            } else {
                InstallEvents.confirm(context, confirm)
            }
        }
        Log.i(TAG, "install session $session: status $status -> $code${message?.let { " ($it)" } ?: ""}")
        // Установка не удалась: отметка обновления больше не нужна (иначе следующая установка подняла бы VPN по ней).
        if (code != "success" && code != "pending_user_action") UpdateMarker.clear(context, "install session $session: $code")
        InstallEvents.deliver(InstallResult(sessionId = session.toLong(), code = code, message = message))
    }

    @Suppress("DEPRECATION")
    private fun confirmIntent(intent: Intent): Intent? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
        } else {
            intent.getParcelableExtra(Intent.EXTRA_INTENT)
        }

    private companion object {
        const val TAG = "TayraUpdate"
    }
}

/** Связь приёмника итогов с работающим интерфейсом: MainActivity подключает слушателя и себя. */
object InstallEvents {
    @Volatile
    var listener: ((InstallResult) -> Unit)? = null

    @Volatile
    private var activity: WeakReference<Activity>? = null

    fun attach(a: Activity?) {
        activity = a?.let { WeakReference(it) }
    }

    fun deliver(r: InstallResult) {
        val l = listener
        if (l == null) {
            Log.w("TayraUpdate", "install result ${r.code} arrived while the interface is not running")
            return
        }
        l(r)
    }

    // Окно подтверждения — из активности (её окно видно, запуск из фона Android запрещает); активности нет — из
    // контекста приёмника с NEW_TASK, это строка в журнале.
    @SuppressLint("UnsafeIntentLaunch")
    fun confirm(context: Context, confirm: Intent) {
        val a = activity?.get()
        try {
            if (a != null && !a.isFinishing) {
                a.startActivity(confirm)
            } else {
                Log.w("TayraUpdate", "no activity for the install confirmation: starting it as a new task")
                context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        } catch (e: Exception) {
            Log.e("TayraUpdate", "install confirmation did not open: ${e.javaClass.simpleName}")
            deliver(InstallResult(sessionId = -1, code = "update_install_failed", message = "confirmation did not open"))
        }
    }
}

/** Чистые правила без Android API — проверяются тестами на JVM (src/test). */
object InstallStatus {
    /** Код итога PackageInstaller (docs/05-errors.md, «Обновления»); незнакомый — `update_install_failed`. */
    fun codeOf(status: Int): String = when (status) {
        PackageInstaller.STATUS_SUCCESS -> "success"
        PackageInstaller.STATUS_PENDING_USER_ACTION -> "pending_user_action"
        PackageInstaller.STATUS_FAILURE_ABORTED -> "update_install_aborted"
        PackageInstaller.STATUS_FAILURE_BLOCKED -> "update_install_blocked"
        PackageInstaller.STATUS_FAILURE_CONFLICT -> "update_install_conflict"
        PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "update_install_incompatible"
        PackageInstaller.STATUS_FAILURE_INVALID -> "update_install_invalid"
        PackageInstaller.STATUS_FAILURE_STORAGE -> "update_install_storage"
        else -> "update_install_failed"
    }

    /**
     * Код итога с учётом телефона: на Samsung с Android 14+ (One UI 6+) установку из приложения запрещает
     * «Автоблокировщик» (Настройки → Безопасность и конфиденциальность → Автоблокировщик) — STATUS_FAILURE_BLOCKED,
     * а на части прошивок — общий STATUS_FAILURE с сообщением о блокировке. Тогда — свой код
     * `update_install_blocked_auto_blocker` с путём в настройках (docs/05-errors.md); иначе — [codeOf].
     */
    fun codeOf(status: Int, manufacturer: String, sdk: Int, message: String?): String {
        val samsungBlocker = manufacturer.equals("samsung", ignoreCase = true) && sdk >= 34
        if (samsungBlocker) {
            if (status == PackageInstaller.STATUS_FAILURE_BLOCKED) return AUTO_BLOCKER
            val m = message?.lowercase().orEmpty()
            if (status == PackageInstaller.STATUS_FAILURE && ("auto blocker" in m || "autoblocker" in m || "auto_blocker" in m)) {
                return AUTO_BLOCKER
            }
        }
        return codeOf(status)
    }

    const val AUTO_BLOCKER = "update_install_blocked_auto_blocker"
}

object CertDigest {
    /** SHA-256 сертификата (DER) — hex в нижнем регистре, как `signing_cert_sha256` списка. */
    fun sha256Hex(der: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(der).joinToString("") { "%02x".format(it) }
}
