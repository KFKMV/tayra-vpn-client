package com.tayravpn.app.vpn

import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppBlockTest {
    private val own = "com.tayravpn.app"

    private fun plan(blocking: String?, kill: Boolean = false) =
        JSONObject("""{"kill_switch":$kill,"blocking":${blocking ?: "null"}}""")

    @Test
    fun blockedAppsOnlyWithoutOwnPackage() {
        val p = BlockPlan.of(plan("""{"mode":"allowed","apps":["a.game","com.tayravpn.app","a.game"]}"""), own)!!
        assertTrue(p.allowed)
        assertEquals(listOf("a.game"), p.packages)
        assertFalse(p.killSwitch)
        assertEquals("only 1 app(s) kill_switch=false", p.describe())
    }

    @Test
    fun killSwitchForAllKeepsOwnPackageOutside() {
        val all = BlockPlan.of(plan("""{"mode":"disallowed","apps":[]}""", kill = true), own)!!
        assertFalse(all.allowed)
        assertEquals(listOf(own), all.packages)
        val bypass = BlockPlan.of(plan("""{"mode":"disallowed","apps":["b.direct",""" + "\"$own\"" + """]}""", kill = true), own)!!
        assertEquals(listOf(own, "b.direct"), bypass.packages)
        assertTrue(bypass.killSwitch)
    }

    @Test
    fun nothingToBlock() {
        assertNull(BlockPlan.of(plan(null), own))
        // Только свой пакет — блокировать некого.
        assertNull(BlockPlan.of(plan("""{"mode":"allowed","apps":["com.tayravpn.app"]}"""), own))
    }

    @Test(expected = JSONException::class)
    fun unknownModeIsAnError() {
        BlockPlan.of(plan("""{"mode":"maybe","apps":[]}"""), own)
    }

    @Test
    fun wantedOnlyWithoutTheVpnTun() {
        val p = BlockPlan(true, listOf("a.game"), false)
        assertTrue(blockingWanted(p, vpnTunUp = false))
        assertFalse(blockingWanted(p, vpnTunUp = true))
        assertFalse(blockingWanted(null, vpnTunUp = false))
    }

    @Test
    fun statusRoundTrip() {
        val s = BlockStatus(active = false, allExcept = true, apps = 2, killSwitch = true, problem = BlockProblems.REVOKED)
        assertEquals(s, BlockStatus.fromJson(s.toJson()))
        assertFalse(BlockStatus(true, false, 1, false, null).toJson().has("problem"))
    }

    @Test
    fun markerIsExplicit() {
        val log = mutableListOf<Pair<String, String>>()
        val f = MemFile()
        val m = BlockMarker(f) { l, msg -> log += l to msg }
        assertFalse(m.wanted())
        m.set(true)
        assertTrue(m.wanted())
        f.text = "{"
        assertFalse(m.wanted())
        assertEquals("warn", log.single().first)
    }

    @Test
    fun quietChannelOnlyForTheBlockingNoticeWithTheSettingOff() {
        assertTrue(quietBlockNotice(blocking = true, blockNotice = false))
        assertFalse(quietBlockNotice(blocking = true, blockNotice = true))
        // Состояние подключения — всегда в канале «Состояние VPN», что бы ни стояло в настройке.
        assertFalse(quietBlockNotice(blocking = false, blockNotice = false))
        assertFalse(quietBlockNotice(blocking = false, blockNotice = true))
    }

    private class MemFile : TextFile {
        var text: String? = null
        override fun read(): String? = text
        override fun write(text: String) {
            this.text = text
        }

        override fun delete(): Boolean {
            text = null
            return true
        }
    }
}
