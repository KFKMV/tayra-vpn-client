package com.tayravpn.app.vpn

import org.json.JSONException
import org.json.JSONObject

// Строка журнала службы о локальной сети при режиме приложений (docs/07, «Доступ к локальной сети без VPN»): чистые
// правила без Android API — проверяются тестами на JVM (src/test, LanLineTest).

/**
 * Итог TayraVpnService.applyApps: [hidden] — сколько приложений исключила система (`apps_system` disallowed: «Скрыть VPN
 * от приложения», а у панели без routing.apps.hidden — все мимо VPN; установленные, без Tayra), [inTun] — пакеты в TUN
 * при `apps_system` allowed (иначе пусто).
 */
data class AppsApplied(val hidden: Int, val inTun: Set<String>)

/** Строка журнала: уровень и текст. */
data class LogLine(val level: String, val text: String)

/**
 * `settings.lan_bypass` ленты native-v1. null — поля нет (панель старше) или тело не разбирается: так и пишется в
 * журнал ([lanLine]), значение не подставляется. План TUN ядро строит из той же ленты; здесь — только для журнала.
 */
fun lanBypassOf(feed: ByteArray): Boolean? = try {
    val settings = JSONObject(String(feed, Charsets.UTF_8)).optJSONObject("settings")
    if (settings == null || !settings.has("lan_bypass")) null else settings.getBoolean("lan_bypass")
} catch (e: JSONException) {
    null
}

/**
 * Сколько приложений видят локальную сеть при выключенном «Доступе к локальной сети без VPN» — те, что вне TUN (решение
 * 28.10.2026; docs/07, «Доступ к локальной сети без VPN»). Приложения в TUN — через VPN и «напрямую через Tayra» — её не
 * видят: частные сети для них отклоняет ядро. По `apps_system` плана ([system]): disallowed — [hidden] (исключённые
 * системой: «Скрыть VPN от приложения», у панели без routing.apps.hidden — все мимо VPN); allowed (панель без hidden при
 * «Только выбранные приложения через VPN») — видимые приложению пакеты [installed], которых нет в TUN ([inTun]: список
 * «через VPN», «Без интернета» и сам Tayra), [installed] null (PackageManager отказал) — null, число неизвестно; none — 0.
 */
fun lanReachApps(system: String, hidden: Int, installed: List<String>?, inTun: Set<String>): Int? = when (system) {
    "disallowed" -> hidden
    "allowed" -> installed?.distinct()?.count { it !in inTun }
    else -> 0
}

/**
 * Строка о локальной сети при режиме приложений ([mode] bypass или only) и при «все через VPN» (all), если система
 * исключила скрытые приложения («Скрыть VPN от приложений», [reach] больше 0): «Доступ к локальной сети без VPN» выключен —
 * она закрыта для всех приложений в TUN, в том числе «напрямую через Tayra», а приложения вне TUN (их [reach],
 * [lanReachApps]) видят её всегда — Android не даёт это ограничить. Никого вне TUN — строка, что закрыта для всех. Имена
 * пакетов не пишутся — только число. Доступ включён или режима приложений нет — строки нет; в ленте нет `lan_bypass` —
 * строка `warn` об этом.
 */
fun lanLine(lanBypass: Boolean?, mode: String, reach: Int?): LogLine? {
    if (mode == "all" && (reach ?: 0) == 0) return null
    if (mode != "bypass" && mode != "only" && mode != "all") return null
    return when (lanBypass) {
        true -> null
        null -> LogLine("warn", "lan: the feed has no settings.lan_bypass: lan access of apps in the vpn is not known")
        false -> LogLine(
            "info",
            when (reach) {
                null -> "lan: closed for apps in tayra, including direct through tayra; apps hidden from the vpn by " +
                    "the system still reach the lan (android), their number is unknown"
                0 -> "lan: closed for all apps, including direct through tayra; no app is hidden from the vpn by the system"
                else -> "lan: closed for apps in tayra, including direct through tayra; $reach app(s) hidden from the vpn " +
                    "by the system still reach the lan (android)"
            },
        )
    }
}
