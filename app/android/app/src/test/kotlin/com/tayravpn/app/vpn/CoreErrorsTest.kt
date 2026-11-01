package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class CoreErrorsTest {
    @Test
    fun codeFromCoreException() {
        assertEquals("endpoint_not_found", coreErrorCode("endpoint_not_found: endpoint de-1/x cannot start"))
        assertEquals("feed_json_invalid", coreErrorCode("feed_json_invalid: native-v1 body: unexpected EOF"))
        // Без кода в начале — внутренняя ошибка, а не пустой код.
        assertEquals(CoreCodes.INTERNAL, coreErrorCode("go: something broke"))
        assertEquals(CoreCodes.INTERNAL, coreErrorCode(null))
        assertEquals(CoreCodes.INTERNAL, coreErrorCode("Endpoint: x"))
    }

    @Test
    fun actions() {
        assertEquals(Action.UPDATE_APP, actionFor("engine_not_built"))
        assertEquals(Action.GRANT_PERMISSION, actionFor(VpnErrorCodes.PERMISSION_DENIED))
        assertEquals(Action.CONTACT_SUPPORT, actionFor(CoreCodes.INTERNAL))
        assertEquals(Action.RETRY, actionFor("probe_failed"))
    }

    @Test
    fun routesByAndroidVersion() {
        val routes = listOf("0.0.0.0/0", "::/0")
        val exclude = listOf("192.168.0.0/16")
        val legacy = listOf("0.0.0.0/1", "128.0.0.0/2")
        assertEquals(RoutePlan(routes, exclude), routesFor(33, routes, exclude, legacy))
        assertEquals(RoutePlan(routes, exclude), routesFor(35, routes, exclude, legacy))
        assertEquals(RoutePlan(legacy, emptyList()), routesFor(29, routes, exclude, legacy))
        assertEquals(RoutePlan(legacy, emptyList()), routesFor(32, routes, exclude, legacy))
    }

    @Test
    fun ownPackageStaysInTheVpn() {
        val own = "com.tayravpn.app"
        assertEquals(AppsPlan(listOf("a.b"), true), appsFor("disallowed", listOf("a.b", own), own))
        assertEquals(AppsPlan(listOf("a.b"), false), appsFor("disallowed", listOf("a.b"), own))
        assertEquals(AppsPlan(listOf("a.b", own), true), appsFor("allowed", listOf("a.b"), own))
        assertEquals(AppsPlan(listOf(own, "a.b"), false), appsFor("allowed", listOf(own, "a.b"), own))
        assertEquals(AppsPlan(emptyList(), false), appsFor("none", listOf("a.b"), own))
    }

    @Test
    fun prefixes() {
        assertEquals("172.19.0.1" to 30, splitPrefix("172.19.0.1/30"))
        assertEquals("fdfe:dcba:9876::1" to 126, splitPrefix("fdfe:dcba:9876::1/126"))
    }

    /**
     * Приложения мимо VPN (решение 28.10.2026): «напрямую через Tayra» система не трогает (они в TUN), исключает только
     * «скрыть VPN»; журнал — числа без пакетов, свой пакет не в счёт.
     */
    @Test
    fun appsOutsideVpnSummary() {
        val own = "com.tayravpn.app"
        // bypass: скрыт банк, карты — напрямую через Tayra.
        assertEquals(AppsPlan(listOf("a.bank"), false), appsFor("disallowed", listOf("a.bank"), own))
        assertEquals(AppsSummary("1", "1"), appsSummary("disallowed", listOf("b.maps", own), false, own, 1))
        // only: напрямую — все остальные, скрыт банк.
        assertEquals(AppsSummary("others", "1"), appsSummary("disallowed", emptyList(), true, own, 1))
        // Панель без hidden: bypass — все мимо VPN системой, only — системой все, кроме выбранных.
        assertEquals(AppsSummary("0", "2"), appsSummary("disallowed", emptyList(), false, own, 2))
        assertEquals(AppsSummary("0", "all_others"), appsSummary("allowed", emptyList(), false, own, 0))
        assertEquals(AppsSummary("0", "0"), appsSummary("none", emptyList(), false, own, 0))
    }
}
