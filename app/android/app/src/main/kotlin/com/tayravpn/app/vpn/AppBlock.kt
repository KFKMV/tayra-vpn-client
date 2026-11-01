package com.tayravpn.app.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * «Без интернета» и kill switch для приложений через VPN (VPN-system docs/04, «Приложения без интернета и kill switch
 * для приложений»; docs/07-configuration.md, «Блокировка приложений»). Здесь — только правила (unit-тесты на JVM);
 * TUN, уведомление и переходы — в [TayraVpnService].
 *
 * - **VPN работает:** приложения «Без интернета» входят в TUN (план ядра, `TunPlan.apps`), их соединения отклоняет
 *   sing-box по владельцу соединения (`Platform.connectionOwner`). Переподключение — TUN не закрывается (kill switch
 *   там уже есть).
 * - **VPN не подключён** (выключен пользователем, подключается, отказ): «блокирующий» VPN — TUN без выхода только для
 *   [BlockPlan.packages] (`allowed`) или для всех, кроме них (`disallowed`, kill switch при «все» и «мимо VPN»). Пакеты из
 *   TUN никто не читает: ядро Linux отбрасывает их, когда очередь TUN полна, — соединения приложений ждут и кончаются
 *   ошибкой самого приложения. Свой пакет никогда не блокируется: запросы приложения к API и ленте идут напрямую.
 * - **Ограничения Android:** активно только одно VPN-приложение. Включили другой VPN (служба получает onRevoke) или
 *   разрешения VPN у Tayra нет — блокирующий VPN не поднять: [BlockStatus.problem], строка в журнале и уведомление.
 */
data class BlockPlan(
    /** true — только [packages] (addAllowedApplication); false — все, кроме [packages] (addDisallowedApplication). */
    val allowed: Boolean,
    val packages: List<String>,
    /** Блокировка включает kill switch (приложения через VPN), а не только «Без интернета». */
    val killSwitch: Boolean,
) {
    /** Строка для журнала: без имён пакетов (это данные пользователя) — только вид и счёт. */
    fun describe(): String = "${if (allowed) "only" else "all except"} ${packages.size} app(s) kill_switch=$killSwitch"

    companion object {
        /**
         * План блокирующего VPN из плана TUN ядра (`TunPlan.blocking`, `kill_switch`); блокировать нечего — null. Свой
         * пакет [own]: из allowed убирается (себя не блокируем), в disallowed добавляется первым (приложение выходит
         * в интернет само). allowed пустой после этого — null. Не та форма — [JSONException] (план ядра всегда полный).
         */
        fun of(plan: JSONObject, own: String): BlockPlan? {
            if (plan.isNull("blocking")) return null
            val b = plan.getJSONObject("blocking")
            val apps = b.getJSONArray("apps").let { a -> List(a.length()) { a.getString(it) } }
            val killSwitch = plan.getBoolean("kill_switch")
            return when (val mode = b.getString("mode")) {
                "allowed" -> apps.filter { it != own }.distinct().takeIf { it.isNotEmpty() }?.let { BlockPlan(true, it, killSwitch) }
                "disallowed" -> BlockPlan(false, (listOf(own) + apps.filter { it != own }).distinct(), killSwitch)
                else -> throw JSONException("blocking mode $mode")
            }
        }
    }
}

/** Почему блокировка нужна, но не действует (постоянные коды; тексты — уведомление службы и экран приложения). */
object BlockProblems {
    /** VpnService.prepare ≠ null: разрешения VPN у Tayra нет или выбран другой VPN. */
    const val PERMISSION = "block_vpn_permission"

    /** onRevoke: система отдала VPN другому приложению (или пользователь выключил Tayra в настройках VPN). */
    const val REVOKED = "block_vpn_revoked"

    /** Builder.establish вернул null или бросил исключение. */
    const val ESTABLISH = "block_tun_failed"

    /** План TUN по ленте не строится (лента не разбирается ядром, нет настроек устройства). */
    const val PLAN = "block_plan_failed"
}

/**
 * Состояние блокировки для интерфейса (JSON подбора, ключ «blocking») и уведомления. [active] — блокирующий TUN поднят;
 * [apps] — сколько приложений блокируется (allowed) или сколько исключено (disallowed, без своего пакета);
 * [problem] — код [BlockProblems], если блокировка нужна, но не действует.
 */
data class BlockStatus(
    val active: Boolean,
    val allExcept: Boolean,
    val apps: Int,
    val killSwitch: Boolean,
    val problem: String?,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("active", active).put("all_except", allExcept).put("apps", apps).put("kill_switch", killSwitch)
        .also { o -> problem?.let { o.put("problem", it) } }

    companion object {
        fun fromJson(o: JSONObject): BlockStatus = BlockStatus(
            active = o.getBoolean("active"),
            allExcept = o.getBoolean("all_except"),
            apps = o.getInt("apps"),
            killSwitch = o.getBoolean("kill_switch"),
            problem = if (o.has("problem")) o.getString("problem") else null,
        )
    }
}

/**
 * Нужна ли блокировка сейчас: VPN не подключён и не подключается своим TUN ([vpnTunUp] — у службы поднят TUN туннеля:
 * подключение, проверка, подбор, переподключение) и есть [plan]. Пока туннель поднят, блокируемые приложения
 * отклоняет ядро, а kill switch держит сам TUN.
 */
fun blockingWanted(plan: BlockPlan?, vpnTunUp: Boolean): Boolean = plan != null && !vpnTunUp

/**
 * Постоянное уведомление — в тихом канале «Блокировка приложений (тихо)» (VpnNotifications.CHANNEL_BLOCK_QUIET): оно
 * сейчас про блокировку ([blocking] — VPN не подключён, блокирующий VPN работает) и настройка «Показывать уведомление о
 * блокировке» ([blockNotice], ServiceSettings) выключена. Состояние подключения всегда — в канале «Состояние VPN».
 */
fun quietBlockNotice(blocking: Boolean, blockNotice: Boolean): Boolean = blocking && !blockNotice

/**
 * Отметка для BootReceiver (`noBackupFilesDir/vpn/block.json`): нужна ли блокировка после перезагрузки. Лента
 * зашифрована и читается в службе; приёмнику загрузки достаточно этого признака, чтобы поднять службу.
 */
class BlockMarker(private val file: TextFile, private val log: LogSink) {
    /** Нет файла или он испорчен — false со строкой в журнале (испорчен — `warn`). */
    fun wanted(): Boolean {
        val text = try {
            file.read()
        } catch (e: java.io.IOException) {
            log("error", "block marker is not readable (${e.javaClass.simpleName}): no blocking after a reboot")
            return false
        } ?: return false
        return try {
            JSONObject(text).getBoolean("wanted")
        } catch (e: JSONException) {
            log("warn", "block marker is damaged: no blocking after a reboot until the service writes it again")
            false
        }
    }

    /** Записать; отказ — строка `error` (блокировка сейчас работает, после перезагрузки — нет). */
    fun set(wanted: Boolean) {
        try {
            file.write(JSONObject().put("wanted", wanted).toString())
        } catch (e: java.io.IOException) {
            log("error", "block marker is not saved (${e.javaClass.simpleName}): after a reboot blocking starts only with the app")
        }
    }
}

/** Пакеты списка JSON (для журнала и тестов). */
fun JSONArray.strings(): List<String> = List(length()) { getString(it) }
