package com.tayravpn.app.platform

import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import java.io.ByteArrayOutputStream
import java.util.Locale

/**
 * Мост «платформа» (pigeons/platform_api.dart): идентификатор устройства, модель телефона, ссылки App Link,
 * которыми система открыла приложение, установленные приложения для настройки «Список приложений», оптимизация батареи
 * и системные экраны батареи и VPN (экраны «Работа в фоне» и «Защита от утечек», docs/07). Живёт в процессе
 * интерфейса рядом с MainActivity; installedApps, appIcon, countryNames и lanProbe Pigeon вызывает в фоновом потоке
 * (TaskQueue): главный поток нужен Flutter для касаний и кадров (docs/07, «Зависания интерфейса»).
 */
class PlatformHost(private val context: Context, onMainThreadStall: (Long) -> Unit) : PlatformHostApi {
    private var launchLink: String? = null

    /** Слежение за главным потоком (MainThreadWatch.kt): включает интерфейс, паузу и возобновление — MainActivity. */
    val mainThread = MainThreadWatch(Handler(Looper.getMainLooper()), onMainThreadStall)

    override fun watchMainThread(tickMs: Long, thresholdMs: Long) = mainThread.configure(tickMs, thresholdMs)

    /** Intent запуска или onNewIntent: ссылка App Link запоминается до takeLaunchLink, остальное — не ссылка. */
    fun rememberLaunch(intent: Intent?): String? {
        val link = AppLinks.linkOf(intent?.action, intent?.dataString)
        if (link != null) launchLink = link
        return link
    }

    // ANDROID_ID — постоянный идентификатор этого приложения на этом телефоне и пользователе (с Android 8 свой у
    // каждой подписи приложения): ровно то, что нужно для «один пробный период на устройство» (VPN-system docs/05).
    @SuppressLint("HardwareIds")
    override fun identity(): DeviceIdentity {
        val id = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        if (id.isNullOrBlank()) {
            // Без идентификатора пробный период не запросить честно: ошибка с кодом, а не случайный UUID.
            Log.e(TAG, "ANDROID_ID is not available")
            throw FlutterError("device_id_unavailable", "ANDROID_ID is not available", null)
        }
        return DeviceIdentity(deviceId = id, model = DeviceNames.of(Build.MANUFACTURER, Build.MODEL))
    }

    override fun takeLaunchLink(): String? {
        val link = launchLink
        launchLink = null
        return link
    }

    override fun countryNames(codes: List<String>, lang: String): Map<String, String> =
        CountryNames.of(codes, lang)

    /**
     * Установленные приложения, видимые приложению. С Android 11 список ограничен видимостью пакетов: манифест объявляет
     * `<queries>` с MAIN/LAUNCHER — видны все приложения со значком в списке приложений телефона (и пакеты, которые
     * система показывает всем). QUERY_ALL_PACKAGES не используется: Google Play разрешает его только приложениям, которым
     * без него не обойтись, а выбор приложения для VPN — это приложения со значком. Системные без значка поэтому видны не
     * все — это описано в docs/07-configuration.md («Список приложений»).
     */
    override fun installedApps(): InstalledApps {
        val pm = context.packageManager
        val entries = try {
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val launcherActivities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(launcherIntent, 0)
            }
            val launcher = launcherActivities.map { it.activityInfo.packageName }.toSet()
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(0)
            }
            apps.map { info ->
                AppEntry(
                    packageName = info.packageName,
                    label = info.loadLabel(pm).toString(),
                    system = AppChoice.isSystem(
                        info.flags and ApplicationInfo.FLAG_SYSTEM != 0,
                        info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0,
                    ),
                    launcher = info.packageName in launcher,
                )
            }
        } catch (e: Exception) {
            Log.e(TAG, "installed apps are not readable", e)
            throw FlutterError("apps_list_unavailable", "installed apps are not readable: ${e.javaClass.simpleName}", null)
        }
        val visible = AppChoice.visible(entries, context.packageName)
        // Имена пакетов в журнал не пишутся (это данные пользователя): только счёт.
        Log.i(TAG, "installed apps: ${visible.size} visible, ${visible.count { it.launcher }} with a launcher icon, " +
            "${visible.count { it.system }} system")
        return InstalledApps(
            ownPackage = context.packageName,
            apps = visible.map { InstalledApp(it.packageName, it.label, it.system, it.launcher) },
        )
    }

    override fun appIcon(packageName: String, sizePx: Long): ByteArray? {
        val size = AppChoice.iconSize(sizePx)
        if (size.toLong() != sizePx) Log.w(TAG, "app icon: size $sizePx px is out of bounds, $size px is drawn")
        return try {
            val icon = context.packageManager.getApplicationIcon(packageName)
            val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            icon.setBounds(0, 0, size, size)
            icon.draw(Canvas(bitmap))
            ByteArrayOutputStream().use { out ->
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
                bitmap.recycle()
                out.toByteArray()
            }
        } catch (e: PackageManager.NameNotFoundException) {
            // Удалено, пока открыт список, или не видно приложению: общий значок (имя пакета — данные пользователя).
            Log.w(TAG, "app icon: the package is not visible or not installed, a generic icon is shown")
            null
        } catch (e: Exception) {
            Log.w(TAG, "app icon is not drawable (${e.javaClass.simpleName}), a generic icon is shown")
            null
        }
    }

    // ---------- Работа в фоне и батарея (docs/07, «Doze и батарея») ----------

    override fun batteryStatus(): BatteryStatus {
        val pm = context.getSystemService(PowerManager::class.java)
            ?: throw FlutterError("battery_settings_unavailable", "power manager is not available", null)
        val s = BatteryStatus(
            ignoringOptimizations = pm.isIgnoringBatteryOptimizations(context.packageName),
            samsung = BatteryScreens.isSamsung(Build.MANUFACTURER),
            powerSaveMode = pm.isPowerSaveMode,
        )
        Log.i(TAG, "battery: ignoring optimizations=${s.ignoringOptimizations} samsung=${s.samsung} power save=${s.powerSaveMode}")
        return s
    }

    // Только по кнопке после объяснения на экране «Работа в фоне» (правила Google Play для этого окна).
    @SuppressLint("BatteryLife")
    override fun requestIgnoreBatteryOptimizations() = open(
        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${context.packageName}")),
        "battery optimization request",
        "battery_settings_unavailable",
    )

    /**
     * Samsung: экран батареи «Обслуживание устройства» (имена активностей разные в версиях One UI — по очереди, каждый
     * отказ — строка в журнале); не открылся или не Samsung — явный запасной путь: сведения о приложении.
     */
    override fun openBatterySettings(): String {
        if (BatteryScreens.isSamsung(Build.MANUFACTURER)) {
            for (c in BatteryScreens.SAMSUNG_BATTERY) {
                try {
                    context.startActivity(Intent().setComponent(ComponentName(c.first, c.second)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    Log.i(TAG, "battery settings: samsung battery screen ${c.second} opened")
                    return BatteryScreens.OPENED_SAMSUNG
                } catch (e: Exception) {
                    Log.w(TAG, "battery settings: samsung battery screen ${c.second} did not open (${e.javaClass.simpleName})")
                }
            }
            Log.w(TAG, "battery settings: no samsung battery screen opened: opening the app details instead")
        }
        open(
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}")),
            "app details",
            "battery_settings_unavailable",
        )
        return BatteryScreens.OPENED_APP_DETAILS
    }

    override fun openVpnSettings() = open(Intent(Settings.ACTION_VPN_SETTINGS), "vpn settings", "vpn_settings_unavailable")

    /**
     * «Частный DNS» на сети по умолчанию (при поднятом VPN — сеть VPN): сервер в режиме «Имя хоста» и используется ли
     * DoT ([privateDnsMode]). Сети нет — `unknown` (строка в журнале Android): интерфейс пишет «не проверено».
     */
    override fun privateDns(): PrivateDnsStatus {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val lp = cm?.activeNetwork?.let { cm.getLinkProperties(it) }
        if (lp == null) {
            Log.w(TAG, "private dns: no default network or its link properties")
            return PrivateDnsStatus(mode = PRIVATE_DNS_UNKNOWN)
        }
        val name = lp.privateDnsServerName
        return PrivateDnsStatus(mode = privateDnsMode(name, lp.isPrivateDnsActive), serverName = name)
    }

    /**
     * Проверка локальной сети (pigeons/platform_api.dart, LanProbe): шлюз сети Wi-Fi (нет — Ethernet) под VPN из её
     * LinkProperties и подключение к нему обычным сокетом — через VPN, как у любого приложения в нём ([LanCheck]).
     * Адрес шлюза не покидает эту функцию.
     */
    override fun lanProbe(ports: List<Long>, timeoutMs: Long): LanProbe {
        val cm = context.getSystemService(ConnectivityManager::class.java)
            ?: throw FlutterError("lan_check_unavailable", "connectivity manager is not available", null)
        val nets = try {
            @Suppress("DEPRECATION") // allNetworks: сеть под VPN не по умолчанию, другого списка сетей у Android нет.
            cm.allNetworks.mapNotNull { n ->
                val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                val type = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    else -> return@mapNotNull null
                }
                type to cm.getLinkProperties(n)
            }
        } catch (e: SecurityException) {
            Log.e(TAG, "lan probe: networks are not readable (${e.javaClass.simpleName})")
            throw FlutterError("lan_check_unavailable", "networks are not readable: ${e.javaClass.simpleName}", null)
        }
        // Wi-Fi — первым: его шлюз и есть «локальная сеть» телефона; Ethernet — если Wi-Fi нет.
        val net = nets.firstOrNull { it.first == "wifi" } ?: nets.firstOrNull()
        if (net == null) {
            Log.i(TAG, "lan probe: no wi-fi or ethernet network under the vpn")
            return LanProbe(outcome = LanCheck.NO_LAN, network = "none", ports = emptyList())
        }
        val gw = LanCheck.gateway(net.second?.routes.orEmpty().filter { it.isDefaultRoute && it.hasGateway() }.map { it.gateway })
        if (gw == null) {
            Log.i(TAG, "lan probe: the ${net.first} network has no private ipv4 gateway")
            return LanProbe(outcome = LanCheck.NO_GATEWAY, network = net.first, ports = emptyList())
        }
        require(ports.all { it in 1L..65535L } && timeoutMs in 1L..LanCheck.MAX_TIMEOUT_MS.toLong()) {
            "lan probe: ports must be 1..65535 and the timeout 1..${LanCheck.MAX_TIMEOUT_MS} ms"
        }
        val (outcome, lines) = LanCheck.probe(gw, ports.map { it.toInt() }, timeoutMs.toInt())
        Log.i(TAG, "lan probe: network=${net.first} outcome=$outcome ports=$lines")
        return LanProbe(outcome = outcome, network = net.first, ports = lines)
    }

    private fun open(intent: Intent, what: String, code: String) {
        try {
            context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            Log.i(TAG, "$what opened")
        } catch (e: Exception) {
            Log.e(TAG, "$what did not open: ${e.javaClass.simpleName}")
            throw FlutterError(code, "$what did not open: ${e.javaClass.simpleName}", null)
        }
    }

    private companion object {
        const val TAG = "TayraPlatform"
    }
}

/** Чистые правила без Android API — проверяются тестами на JVM (src/test). */
object AppLinks {
    private const val ACTION_VIEW = "android.intent.action.VIEW"

    /** Ссылка из intent: только ACTION_VIEW с адресом https; что за путь — решает интерфейс (AppReturn.parse). */
    fun linkOf(action: String?, data: String?): String? =
        if (action == ACTION_VIEW && data != null && data.startsWith("https://")) data else null
}

object CountryNames {
    /**
     * Названия стран на языке [lang] (данные ICU/CLDR системы, как Intl.DisplayNames у кабинета). Код, которого система
     * не знает (ответ совпал с кодом или пуст), в ответ не попадает: интерфейс показывает код и пишет это в журнал.
     */
    fun of(codes: List<String>, lang: String): Map<String, String> {
        val locale = Locale.forLanguageTag(lang)
        val out = LinkedHashMap<String, String>()
        for (code in codes) {
            if (!code.matches(Regex("^[A-Za-z]{2}$"))) continue
            val name = Locale.Builder().setRegion(code.uppercase()).build().getDisplayCountry(locale)
            if (name.isNotBlank() && !name.equals(code, ignoreCase = true)) out[code] = name
        }
        return out
    }
}

object DeviceNames {
    /** Длина имени устройства на панели (devices.MaxNameLen в VPN-system). */
    const val MAX_LEN = 64

    /**
     * Имя по умолчанию: «Производитель Модель» («Google Pixel 8»), без повтора, если модель уже начинается с
     * производителя («samsung SM-S918B» → «Samsung SM-S918B»). Пусто — «Android».
     */
    fun of(manufacturer: String?, model: String?): String {
        val maker = manufacturer.orEmpty().trim().replaceFirstChar { it.titlecase() }
        val m = model.orEmpty().trim()
        val name = when {
            m.isEmpty() && maker.isEmpty() -> "Android"
            m.isEmpty() -> maker
            maker.isEmpty() || m.startsWith(maker, ignoreCase = true) -> m.replaceFirstChar { it.titlecase() }
            else -> "$maker $m"
        }
        return name.take(MAX_LEN).trim()
    }
}

/** Режимы «Частного DNS» для интерфейса (pigeons/platform_api.dart, PrivateDnsStatus.mode). */
const val PRIVATE_DNS_STRICT = "strict"
const val PRIVATE_DNS_OPPORTUNISTIC = "opportunistic"
const val PRIVATE_DNS_NONE = "none"
const val PRIVATE_DNS_UNKNOWN = "unknown"

/**
 * Режим по свойствам сети: задан сервер — `strict` (Android пишет его имя только в режиме «Имя хоста»); DoT используется
 * без сервера — `opportunistic`; иначе — `none` («Выключено» или «Автоматически», когда DoT на адрес DNS сети не
 * ответил: с нашим TUN так всегда — ядро отклоняет 853 на адрес DNS TUN, docs/07, «Проверка подключения»).
 */
fun privateDnsMode(serverName: String?, active: Boolean): String = when {
    !serverName.isNullOrEmpty() -> PRIVATE_DNS_STRICT
    active -> PRIVATE_DNS_OPPORTUNISTIC
    else -> PRIVATE_DNS_NONE
}
