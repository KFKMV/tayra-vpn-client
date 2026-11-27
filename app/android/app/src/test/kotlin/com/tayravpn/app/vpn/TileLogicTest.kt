package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TileLogicTest {
    private val failed = VpnState.Failed("no_working_endpoint", Action.RETRY)

    @Test
    fun lookFollowsTheServiceState() {
        assertEquals(TileLook.ON, tileLook(VpnState.Connected(1)))
        assertEquals(TileLook.ON, tileLook(VpnState.Checking(1, quiet = false)))
        assertEquals(TileLook.ON, tileLook(VpnState.Selecting))
        // Переподключение: TUN поднят, трафик мимо VPN не идёт — плитка включена.
        assertEquals(TileLook.ON, tileLook(VpnState.Reconnecting))
        assertEquals(TileLook.BUSY, tileLook(VpnState.Connecting))
        assertEquals(TileLook.BUSY, tileLook(VpnState.Probing))
        assertEquals(TileLook.BUSY, tileLook(VpnState.Disconnecting))
        assertEquals(TileLook.OFF, tileLook(VpnState.Disconnected))
        assertEquals(TileLook.OFF, tileLook(failed))
    }

    @Test
    fun oneTapConnectsOrDisconnects() {
        assertEquals(TileAction.CONNECT, tileAction(VpnState.Disconnected, permissionNeeded = false, signedIn = true))
        assertEquals(TileAction.CONNECT, tileAction(failed, permissionNeeded = false, signedIn = true))
        assertEquals(TileAction.DISCONNECT, tileAction(VpnState.Connected(1), permissionNeeded = true, signedIn = false))
        assertEquals(TileAction.DISCONNECT, tileAction(VpnState.Reconnecting, permissionNeeded = false, signedIn = true))
        // Идёт подключение — нажатие отменяет его (как «Отменить» в уведомлении).
        assertEquals(TileAction.DISCONNECT, tileAction(VpnState.Connecting, permissionNeeded = false, signedIn = true))
        assertEquals(TileAction.WAIT, tileAction(VpnState.Disconnecting, permissionNeeded = false, signedIn = true))
    }

    @Test
    fun noPermissionOrNoSignInOpensTheApp() {
        assertEquals(TileAction.OPEN_APP_PERMISSION, tileAction(VpnState.Disconnected, permissionNeeded = true, signedIn = true))
        assertEquals(TileAction.OPEN_APP_PERMISSION, tileAction(VpnState.Disconnected, permissionNeeded = true, signedIn = false))
        assertEquals(TileAction.OPEN_APP_SIGN_IN, tileAction(VpnState.Disconnected, permissionNeeded = false, signedIn = false))
        assertTrue(tileNeedsPrerequisites(VpnState.Disconnected))
        assertTrue(tileNeedsPrerequisites(failed))
        assertFalse(tileNeedsPrerequisites(VpnState.Connected(1)))
    }
}
