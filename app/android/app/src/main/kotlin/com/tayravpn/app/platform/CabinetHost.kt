package com.tayravpn.app.platform

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import androidx.browser.customtabs.CustomTabColorSchemeParams
import androidx.browser.customtabs.CustomTabsCallback
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import androidx.browser.customtabs.CustomTabsService
import androidx.browser.customtabs.CustomTabsServiceConnection
import androidx.browser.customtabs.CustomTabsSession
import androidx.browser.trusted.TrustedWebActivityIntentBuilder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

/**
 * Кабинет из приложения (pigeons/platform_api.dart, CabinetHostApi; docs/01, «Кабинет из приложения»; docs/07, «Кабинет:
 * TWA и Custom Tab»). Одноразовая ссылка кабинета открывается в Trusted Web Activity — вкладке браузера без строки
 * адреса, — если браузер умеет TWA и подтвердил связь origin кабинета с приложением по /.well-known/assetlinks.json
 * (`delegate_permission/common.handle_all_urls`, ANDROID_APP_CERT_SHA256 на панели — тот же файл, что для App Links).
 * Иначе — явный запасной путь: Custom Tab со строкой адреса, причина — в ответе (интерфейс пишет её в журнал).
 *
 * Запуск — из [activity] без FLAG_ACTIVITY_NEW_TASK: вкладка в задаче приложения поверх его экрана (не отдельной задачей
 * браузера в «Недавних»), «назад» возвращает на тот же экран. Цвета — тема приложения ([CabinetStyle]).
 * Связь со службой Custom Tabs держится, пока вкладка может быть открыта: до следующего открытия или [close].
 * Адрес в журнал не пишется (во фрагменте — одноразовый код): только origin и пакет браузера.
 */
class CabinetHost(private val activity: Activity) : CabinetHostApi {
    private var connection: CustomTabsServiceConnection? = null

    override suspend fun openCabinet(url: String, style: CabinetStyle): CabinetOpened {
        val uri = Uri.parse(url)
        val origin = CabinetTabs.origin(url)
        val choice = CabinetTabs.choose(CabinetTabs.defaultBrowser(defaultBrowserPackage()), providers())
        close()
        return when (choice) {
            is CabinetTabs.Choice.Unavailable -> {
                Log.w(TAG, "cabinet: ${choice.reason}")
                CabinetOpened(mode = CabinetTabs.NONE, reason = choice.reason)
            }
            is CabinetTabs.Choice.CustomTab -> {
                val c = connect(choice.packageName, null)
                customTab(choice.packageName, c.session, uri, style, listOfNotNull(choice.reason, c.failure).joinToString("; "))
            }
            is CabinetTabs.Choice.Twa -> {
                if (origin == null) {
                    return customTab(choice.packageName, null, uri, style, "not an https address: no Trusted Web Activity")
                }
                val verdict = CompletableDeferred<Boolean>()
                val callback = object : CustomTabsCallback() {
                    // Поток Binder: CompletableDeferred потокобезопасен, ответ ждёт корутина на главном потоке.
                    override fun onRelationshipValidationResult(relation: Int, requestedOrigin: Uri, result: Boolean, extras: Bundle?) {
                        if (relation == CustomTabsService.RELATION_HANDLE_ALL_URLS) verdict.complete(result)
                    }
                }
                val c = connect(choice.packageName, callback)
                val session = c.session
                    ?: return customTab(choice.packageName, null, uri, style, c.failure ?: "no custom tabs session")
                if (!session.validateRelationship(CustomTabsService.RELATION_HANDLE_ALL_URLS, Uri.parse(origin), null)) {
                    return customTab(choice.packageName, session, uri, style, "${choice.packageName} did not start the $origin relationship check")
                }
                val verified = withTimeoutOrNull(CabinetTabs.VALIDATION_TIMEOUT_MS) { verdict.await() }
                val reason = CabinetTabs.relationshipReason(origin, verified)
                if (reason != null) return customTab(choice.packageName, session, uri, style, reason)
                launch("trusted web activity in ${choice.packageName}") {
                    TrustedWebActivityIntentBuilder(uri)
                        .setDefaultColorSchemeParams(colors(style))
                        .setColorScheme(scheme(style))
                        .build(session)
                        .launchTrustedWebActivity(activity)
                }
                Log.i(TAG, "cabinet: $origin opened as a trusted web activity in ${choice.packageName}" +
                    (choice.note?.let { " ($it)" } ?: ""))
                CabinetOpened(mode = CabinetTabs.TWA, browser = choice.packageName, reason = choice.note)
            }
        }
    }

    /** Отвязаться от службы Custom Tabs браузера (новое открытие или движок Flutter закрывается). */
    fun close() {
        val c = connection ?: return
        connection = null
        try {
            activity.unbindService(c)
        } catch (e: IllegalArgumentException) {
            // Служба уже отвязана (браузер закрылся или обновился): отвязывать нечего.
            Log.i(TAG, "cabinet: custom tabs service was already unbound")
        }
    }

    private class Connected(val session: CustomTabsSession?, val failure: String?)

    /** Подключение к службе Custom Tabs [pkg] и сессия с [callback]; не вышло — [Connected.failure] с причиной. */
    private suspend fun connect(pkg: String, callback: CustomTabsCallback?): Connected =
        withTimeoutOrNull(CabinetTabs.CONNECT_TIMEOUT_MS) {
            suspendCancellableCoroutine { cont ->
                val conn = object : CustomTabsServiceConnection() {
                    override fun onCustomTabsServiceConnected(name: ComponentName, client: CustomTabsClient) {
                        client.warmup(0)
                        val session = client.newSession(callback)
                        if (cont.isActive) {
                            cont.resume(Connected(session, if (session == null) "$pkg did not open a custom tabs session" else null))
                        }
                    }

                    override fun onServiceDisconnected(name: ComponentName) {
                        Log.w(TAG, "cabinet: custom tabs service of $pkg disconnected")
                        if (connection === this) connection = null
                        if (cont.isActive) cont.resume(Connected(null, "custom tabs service of $pkg disconnected"))
                    }
                }
                val bound = try {
                    CustomTabsClient.bindCustomTabsService(activity, pkg, conn)
                } catch (e: SecurityException) {
                    Log.w(TAG, "cabinet: custom tabs service of $pkg is not bindable: ${e.javaClass.simpleName}")
                    false
                }
                if (bound) connection = conn
                else cont.resume(Connected(null, "custom tabs service of $pkg is not bindable"))
            }
        } ?: Connected(null, "custom tabs service of $pkg did not connect in ${CabinetTabs.CONNECT_TIMEOUT_MS / 1000} s")

    /** Запасной путь: Custom Tab в [pkg] (с сессией, если есть) и причина — в журнал Android и в ответ интерфейсу. */
    private fun customTab(pkg: String, session: CustomTabsSession?, uri: Uri, style: CabinetStyle, reason: String): CabinetOpened {
        launch("custom tab in $pkg") {
            val builder = if (session != null) CustomTabsIntent.Builder(session) else CustomTabsIntent.Builder()
            val tab = builder
                .setDefaultColorSchemeParams(colors(style))
                .setColorScheme(scheme(style))
                .setShowTitle(true)
                .build()
            tab.intent.setPackage(pkg)
            tab.launchUrl(activity, uri)
        }
        Log.w(TAG, "cabinet opened as a custom tab in $pkg: $reason")
        return CabinetOpened(mode = CabinetTabs.CUSTOM_TAB, browser = pkg, reason = reason)
    }

    private fun launch(what: String, start: () -> Unit) {
        try {
            start()
        } catch (e: ActivityNotFoundException) {
            Log.e(TAG, "cabinet: $what did not open: ${e.javaClass.simpleName}")
            throw FlutterError("browser_unavailable", "cabinet: $what did not open", null)
        } catch (e: SecurityException) {
            Log.e(TAG, "cabinet: $what did not open: ${e.javaClass.simpleName}")
            throw FlutterError("browser_unavailable", "cabinet: $what did not open", null)
        }
    }

    private fun colors(style: CabinetStyle): CustomTabColorSchemeParams =
        CustomTabColorSchemeParams.Builder()
            .setToolbarColor(style.toolbarColor.toInt())
            .setNavigationBarColor(style.navigationBarColor.toInt())
            .setNavigationBarDividerColor(style.navigationBarColor.toInt())
            .build()

    private fun scheme(style: CabinetStyle): Int =
        if (style.dark) CustomTabsIntent.COLOR_SCHEME_DARK else CustomTabsIntent.COLOR_SCHEME_LIGHT

    /** Браузеры (ACTION_VIEW https) со службой Custom Tabs, в порядке PackageManager; [CabinetTabs.Provider.twa] — TWA. */
    private fun providers(): List<CabinetTabs.Provider> {
        val pm = activity.packageManager
        val browsers = queryActivities(pm, Intent(Intent.ACTION_VIEW, Uri.parse("https://")))
            .mapNotNull { it.activityInfo?.packageName }
        val services = queryServices(pm, Intent(CustomTabsService.ACTION_CUSTOM_TABS_CONNECTION))
            .mapNotNull { ri ->
                val pkg = ri.serviceInfo?.packageName ?: return@mapNotNull null
                pkg to (ri.filter?.hasCategory(CabinetTabs.TWA_CATEGORY) == true)
            }
            .toMap()
        return browsers.distinct().mapNotNull { pkg -> services[pkg]?.let { CabinetTabs.Provider(pkg, it) } }
    }

    private fun defaultBrowserPackage(): String? {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://"))
        val pm = activity.packageManager
        val ri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return ri?.activityInfo?.packageName
    }

    private fun queryActivities(pm: PackageManager, intent: Intent): List<ResolveInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
        }

    private fun queryServices(pm: PackageManager, intent: Intent): List<ResolveInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(PackageManager.GET_RESOLVED_FILTER.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentServices(intent, PackageManager.GET_RESOLVED_FILTER)
        }

    private companion object {
        const val TAG = "TayraCabinet"
    }
}
