package com.tayravpn.app.vpn

import org.json.JSONObject

/**
 * Постоянная VPN Android и интерфейс VPN без туннеля (docs/07-configuration.md, «Постоянная VPN: пауза и предупреждение
 * Android»). Здесь — только правила (unit-тесты на JVM); TUN, уведомление и экран — в [TayraVpnService].
 *
 * Android показывает поверх экрана «Нет подключения к постоянной VPN» (Vpn.updateAlwaysOnNotification, AOSP), когда у
 * приложения включена постоянная VPN, а его интерфейса VPN нет. Так бывает:
 * - **«Отключить»** — пользователь сам выключил VPN, а Android требует держать его ([HoldReason.PAUSE]);
 * - **подключение после загрузки, обновления или «Подключить»** — лента и сеть ещё не получены, TUN туннеля нет
 *   ([HoldReason.CONNECTING]);
 * - **отказ подключения, отзыв VPN системой, конец службы** — предупреждение законно: служба держать интерфейс не
 *   может или не должна (молча держать «включённый» VPN без работающего туннеля — скрытая подстановка); причину сразу
 *   показывают уведомление и экран приложения, а журнал — строка [alwaysOnGapLine].
 *
 * Переподключение, смена протокола, ленты и сети на это не влияют: там новый TUN поднимается раньше, чем закрывается
 * прежний (replaceTunnel, moveTunnel), а при потере сети TUN остаётся.
 *
 * Чтобы интерфейс не пропадал в первых двух случаях, служба поднимает «держащий» TUN без туннеля ([holdTunSpec]):
 * - [HoldMode.DIRECT] — без маршрутов в интернет и без DNS: Android ведёт трафик и DNS мимо него, через сеть телефона
 *   (то же, что без VPN), а интерфейс VPN есть — предупреждения нет. Приложения — все, как у TUN туннеля без настроек
 *   приложений: тогда переход между ними Android делает на месте (handover «in place»), без нового интерфейса;
 * - [HoldMode.BLOCKED] — при «Блокировать соединения без VPN»: всё внутрь, пакеты никто не читает; трафик блокируется,
 *   как его заблокировал бы сам Android (свой пакет — мимо, как и у Android: приложение VPN блокировка не касается).
 *
 * Пауза — настройка «Пауза вместо отключения» (`vpn_always_on_pause`, ServiceSettings.alwaysOnPause; по умолчанию
 * включена). Видна на главном экране и в постоянном уведомлении; «Подключить» снимает её. После перезагрузки Android
 * снова запускает постоянную VPN, и пауза не сохраняется.
 */
enum class HoldReason(val code: String) {
    /** «Отключить» при постоянной VPN и включённой «Пауза вместо отключения». */
    PAUSE("pause"),

    /** Постоянная VPN подключается, TUN туннеля ещё нет (лента, ожидание сети). */
    CONNECTING("connecting"),
    ;

    companion object {
        fun of(code: String): HoldReason = entries.firstOrNull { it.code == code }
            ?: throw org.json.JSONException("hold reason $code")
    }
}

enum class HoldMode(val code: String) {
    /** Интерфейс без маршрутов в интернет и без DNS: трафик идёт напрямую через сеть телефона. */
    DIRECT("direct"),

    /** «Блокировать соединения без VPN»: всё в интерфейс без выхода — соединения заблокированы. */
    BLOCKED("blocked"),
    ;

    companion object {
        fun of(code: String): HoldMode = entries.firstOrNull { it.code == code }
            ?: throw org.json.JSONException("hold mode $code")
    }
}

/** Держащий интерфейс: зачем ([reason]) и как ([mode]). JSON — ключ «hold» состояния для интерфейса. */
data class HoldPlan(val reason: HoldReason, val mode: HoldMode) {
    fun describe(): String = "reason=${reason.code} mode=${mode.code}"

    fun toJson(): JSONObject = JSONObject().put("reason", reason.code).put("mode", mode.code)

    companion object {
        /** Не та форма — [org.json.JSONException]. */
        fun fromJson(o: JSONObject): HoldPlan = HoldPlan(HoldReason.of(o.getString("reason")), HoldMode.of(o.getString("mode")))
    }
}

/**
 * Что Android сообщил о постоянной VPN Tayra (VpnService.isAlwaysOn, isLockdownEnabled). [alwaysOn] null — не сообщил
 * (отказ системы; строка в журнале пишется там, где спрашивали).
 */
data class AlwaysOnState(val alwaysOn: Boolean?, val lockdown: Boolean)

/** Решение: [plan] — держать интерфейс так; null — не держать. [why] — причина для журнала (всегда). */
data class HoldDecision(val plan: HoldPlan?, val why: String)

/**
 * Держать ли интерфейс VPN без туннеля по причине [reason]. [pauseOn] — настройка «Пауза вместо отключения» (только для
 * [HoldReason.PAUSE]); [appBlocking] — интерфейс и так держит блокирующий VPN приложений (AppBlock.kt).
 */
fun holdDecision(a: AlwaysOnState, reason: HoldReason, pauseOn: Boolean, appBlocking: Boolean): HoldDecision = when {
    a.alwaysOn == null -> HoldDecision(null, "android did not tell the always-on vpn state: the vpn interface is not held")
    !a.alwaysOn -> HoldDecision(null, "always-on vpn is off for tayra: nothing to hold")
    appBlocking -> HoldDecision(null, "app blocking keeps the vpn interface")
    reason == HoldReason.PAUSE && !pauseOn ->
        HoldDecision(null, "pause instead of turning off is off in the settings (${ServiceSettings.KEY_ALWAYS_ON_PAUSE}=false)")
    a.lockdown -> HoldDecision(
        HoldPlan(reason, HoldMode.BLOCKED),
        "always-on vpn with lockdown: the vpn interface is held and blocks connections (as android would)",
    )
    else -> HoldDecision(
        HoldPlan(reason, HoldMode.DIRECT),
        "always-on vpn: the vpn interface is held without routes, traffic goes directly (no android warning)",
    )
}

/**
 * Строка журнала, когда служба оставляет постоянную VPN без интерфейса ([why] — что случилось): Android показывает
 * «Нет подключения к постоянной VPN». Постоянная VPN у Tayra выключена — null (предупреждения не будет, строка не нужна).
 */
fun alwaysOnGapLine(a: AlwaysOnState, why: String): String? = when (a.alwaysOn) {
    false -> null
    null -> "vpn interface closed ($why); the always-on vpn state is unknown: if tayra is the always-on vpn, android shows " +
        "its \"always-on vpn disconnected\" warning"
    true -> "always-on vpn left without a vpn interface ($why): android shows its \"always-on vpn disconnected\" warning; " +
        if (a.lockdown) "connections are blocked until the vpn connects" else "apps go to the internet directly"
}

/** Параметры держащего TUN: адреса и маршруты (адрес, длина префикса), DNS (null — нет), исключённые приложения. */
data class HoldTunSpec(
    val addresses: List<Pair<String, Int>>,
    val routes: List<Pair<String, Int>>,
    val dns: String?,
    val disallowed: List<String>,
)

/**
 * Держащий TUN по [mode]; [own] — пакет приложения. Адреса — свои (не те, что у блокирующего TUN AppBlock: оба могут
 * на миг существовать вместе), обоих семейств: без адреса IPv6 Android закрыл бы IPv6 приложениям в VPN.
 *
 * - [HoldMode.DIRECT]: маршруты — только своя подсеть, DNS нет: соединения и DNS-запросы Android ведёт через сеть
 *   телефона (для VPN без маршрута — сеть по умолчанию; без DNS у VPN — DNS сети по умолчанию, netd). Приложения — все.
 * - [HoldMode.BLOCKED]: весь интернет и DNS внутрь, свой пакет — мимо (запросы к API и ленте, как при блокировке Android).
 */
fun holdTunSpec(mode: HoldMode, own: String): HoldTunSpec {
    val addresses = listOf("172.19.0.5" to 30, "fdfe:dcba:9876::5" to 126)
    return when (mode) {
        HoldMode.DIRECT -> HoldTunSpec(addresses, listOf("172.19.0.4" to 30, "fdfe:dcba:9876::4" to 126), dns = null, disallowed = emptyList())
        HoldMode.BLOCKED -> HoldTunSpec(addresses, listOf("0.0.0.0" to 0, "::" to 0), dns = "172.19.0.6", disallowed = listOf(own))
    }
}
