package com.tayravpn.app.vpn

// Коды ошибок ядра tayra-core (core/coreerr, docs/05-errors.md) из исключений gomobile. Чистый Kotlin: проверяется
// unit-тестом на JVM.

/** Коды службы и ядра, которые служба выставляет сама (описаны в docs/05-errors.md). */
object CoreCodes {
    /** Исключение ядра без кода в начале текста (так быть не должно): показывается как внутренняя ошибка. */
    const val INTERNAL = "internal_error"

    /** Туннеля уже нет (закрыт после отказа замены): замер или перенос на новую сеть не на чем делать. */
    const val TUNNEL_CLOSED = "tunnel_closed"

    /** «Подключить» без ленты native-v1: интерфейс не передал её службе. */
    const val FEED_MISSING = "feed_missing"

    /** У телефона нет сети (нет активной сети или её интерфейса) — туннель не на чем строить. */
    const val NETWORK_UNAVAILABLE = "network_unavailable"

    /** VpnService.Builder.establish() не дал TUN (VPN не разрешён или отозван). */
    const val TUN_ESTABLISH_FAILED = "tun_establish_failed"

    /** Хранилище ключа WireGuard службы отказало (Keystore или диск): открытый ключ интерфейсу не выдан. */
    const val WG_KEY_STORE_FAILED = "wg_key_store_failed"

    /** Режим «только эти приложения через VPN», но ни одно из них не установлено: TUN без allowed пустил бы все. */
    const val APPS_NONE_INSTALLED = "apps_none_installed"

    /** Коды, при которых поможет только новая версия приложения. */
    val UPDATE_APP = setOf(
        "engine_not_built", "engine_unsupported", "feed_schema_unsupported", "feed_requirement_unknown",
    )
}

// Код ядра — слова через подчёркивание (feed_json_invalid): так «go: …» или «open tun: …» за код не принимаются.
private val codePrefix = Regex("^([a-z][a-z0-9]*(?:_[a-z0-9]+)+): ")

/**
 * Код ошибки из текста исключения ядра («код: …», coreerr.Error). Текста нет или кода в начале нет —
 * [CoreCodes.INTERNAL]: вызывающий пишет исключение в журнал целиком, так ошибка без кода не теряется.
 */
fun coreErrorCode(message: String?): String =
    message?.let { codePrefix.find(it)?.groupValues?.get(1) } ?: CoreCodes.INTERNAL

/** Что предложить пользователю при отказе с этим кодом. */
fun actionFor(code: String): Action = when (code) {
    in CoreCodes.UPDATE_APP -> Action.UPDATE_APP
    VpnErrorCodes.PERMISSION_DENIED, CoreCodes.TUN_ESTABLISH_FAILED -> Action.GRANT_PERMISSION
    CoreCodes.INTERNAL -> Action.CONTACT_SUPPORT
    else -> Action.RETRY
}

/** Маршруты TUN по версии Android: excludeRoute есть с Android 13 (API 33); до него — маршруты-дополнение. */
data class RoutePlan(val routes: List<String>, val exclude: List<String>)

fun routesFor(sdkInt: Int, routes: List<String>, exclude: List<String>, legacyRoutes: List<String>): RoutePlan =
    if (sdkInt >= 33) RoutePlan(routes, exclude) else RoutePlan(legacyRoutes, emptyList())

/**
 * Пакеты для Builder по плану ядра (`TunPlan.apps_system`, core/tunnel/plan.go): [packages] — кому
 * addDisallowedApplication (`disallowed`: «скрыть VPN», а у панели без `routing.apps.hidden` — все мимо VPN) или
 * addAllowedApplication (`allowed`: панель без `hidden` при «только выбранные через VPN»); `none` — никому. Пакет самого
 * приложения [own] всегда в VPN: из disallowed он убирается, в allowed добавляется ([ownAdjusted] — список плана так
 * изменён, это пишется в журнал службы). Так запросы приложения к API идут через туннель (docs/07, «Резервные адреса»).
 */
data class AppsPlan(val packages: List<String>, val ownAdjusted: Boolean)

fun appsFor(system: String, apps: List<String>, own: String): AppsPlan = when (system) {
    "disallowed" -> AppsPlan(apps.filter { it != own }, apps.contains(own))
    "allowed" -> if (apps.contains(own)) AppsPlan(apps, false) else AppsPlan(apps + own, true)
    else -> AppsPlan(emptyList(), false)
}

/**
 * Приложения мимо VPN для строки журнала `tun plan applied` (решение 28.10.2026; docs/07, «Приложения мимо VPN»): сколько
 * «напрямую через Tayra» ([throughTayra]: число или `others` — все, кроме выбранных через VPN) и сколько скрыто системой
 * ([hiddenBySystem]: число исключённых `disallowed`, `all_others` при `allowed`). Без имён пакетов: это данные
 * пользователя. [installedHidden] — сколько пакетов `disallowed` система действительно исключила (установлены), свой
 * пакет не в счёт.
 */
data class AppsSummary(val throughTayra: String, val hiddenBySystem: String)

fun appsSummary(system: String, throughTayra: List<String>, throughOthers: Boolean, own: String, installedHidden: Int): AppsSummary =
    AppsSummary(
        throughTayra = if (throughOthers) "others" else throughTayra.count { it != own }.toString(),
        hiddenBySystem = when (system) {
            "disallowed" -> installedHidden.toString()
            "allowed" -> "all_others"
            else -> "0"
        },
    )

/** «адрес/длина» → пара для Builder.addAddress / addRoute. */
fun splitPrefix(prefix: String): Pair<String, Int> {
    val slash = prefix.lastIndexOf('/')
    require(slash > 0) { "not a prefix: $prefix" }
    return prefix.substring(0, slash) to prefix.substring(slash + 1).toInt()
}
