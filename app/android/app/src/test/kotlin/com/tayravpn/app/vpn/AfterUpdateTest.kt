package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Что делает новая версия после установки обновления (AfterUpdate.kt): отметка, её срок и разрешение VPN. */
class AfterUpdateTest {
    private val now = 1_800_000_000_000L
    private fun marker(reconnect: Boolean, from: Long = 3, ageMs: Long = 60_000) = UpdateMarker(reconnect, from, now - ageMs)

    @Test
    fun vpnOnBeforeTheUpdateReconnects() {
        assertEquals(AfterUpdateAction.RECONNECT, AfterUpdate.decide(marker(true), 4, now, vpnPermitted = { true }))
    }

    @Test
    fun vpnOffOrSettingOffStaysOff() {
        assertEquals(AfterUpdateAction.STAY_OFF, AfterUpdate.decide(marker(false), 4, now, vpnPermitted = { true }))
    }

    @Test
    fun thePermissionIsAskedOnlyWhenTheVpnIsToBeRaised() {
        // VpnService.prepare забирает VPN у другого приложения (AutoStart.kt): без нужды его не зовём.
        val never = { throw AssertionError("vpn prepare must not be called") }
        assertEquals(AfterUpdateAction.STAY_OFF, AfterUpdate.decide(marker(false), 4, now, never))
        assertEquals(AfterUpdateAction.UNKNOWN, AfterUpdate.decide(null, 4, now, never))
        assertEquals(AfterUpdateAction.UNKNOWN, AfterUpdate.decide(marker(true, from = 4), 4, now, never))
    }

    @Test
    fun noVpnPermissionAsksToOpenTheApp() {
        assertEquals(AfterUpdateAction.NEEDS_PERMISSION, AfterUpdate.decide(marker(true), 4, now, vpnPermitted = { false }))
    }

    @Test
    fun noFreshMarkerFromAnOlderBuildLeavesTheVpnAlone() {
        assertEquals(AfterUpdateAction.UNKNOWN, AfterUpdate.decide(null, 4, now) { true })
        assertEquals(AfterUpdateAction.UNKNOWN, AfterUpdate.decide(marker(true, from = 4), 4, now) { true })
        assertEquals(AfterUpdateAction.UNKNOWN, AfterUpdate.decide(marker(true, ageMs = UpdateMarker.MAX_AGE_MS + 1), 4, now) { true })
        assertEquals(AfterUpdateAction.UNKNOWN, AfterUpdate.decide(marker(true, ageMs = -1), 4, now) { true })
        assertEquals(AfterUpdateAction.RECONNECT, AfterUpdate.decide(marker(true, ageMs = UpdateMarker.MAX_AGE_MS), 4, now) { true })
        assertTrue(AfterUpdate.describe(null, 4, now, AfterUpdateAction.UNKNOWN).startsWith("no update marker"))
        assertTrue(AfterUpdate.describe(marker(true, from = 5), 4, now, AfterUpdateAction.UNKNOWN).contains("not older than 4"))
    }

    @Test
    fun markerRoundTripsAndADamagedFileIsAReason() {
        val m = marker(true)
        assertEquals(m, UpdateMarker.parse(m.toJson()) { throw AssertionError(it) })
        val problems = mutableListOf<String>()
        assertNull(UpdateMarker.parse("{\"reconnect_vpn\": true}") { problems += it })
        assertNull(UpdateMarker.parse("not json") { problems += it })
        assertEquals(2, problems.size)
        assertTrue(problems.all { it.startsWith("update marker is damaged") })
    }
}
