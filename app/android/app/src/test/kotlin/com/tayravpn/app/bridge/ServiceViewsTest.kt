package com.tayravpn.app.bridge

import com.tayravpn.app.vpn.Action
import com.tayravpn.app.vpn.VpnState
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServiceViewsTest {
    private val view = JSONObject(
        """
        {"current":"de-1/reality","protocol_pinned":false,"place_pinned":true,"revertible":true,
         "variants":[
           {"key":"de-1/reality","node":"de-1","country":"DE","city":"Nuremberg","profile":"vless_reality",
            "label":"VLESS Reality","choice_place":true,"choice_protocol":true,"status":"",
            "probe":{"ok":true,"millis":85,"at":1000}},
           {"key":"de-1/hy2","node":"de-1","country":"DE","city":"Nuremberg","profile":"hysteria2",
            "label":"Hysteria2","choice_place":true,"choice_protocol":true,"status":"",
            "probe":{"ok":false,"code":"probe_failed","at":900}},
           {"key":"de-1/awg","node":"de-1","country":"DE","city":"Nuremberg","profile":"amneziawg",
            "label":"AmneziaWG","choice_place":true,"choice_protocol":false,"status":"device_key_required"}
         ],
         "last_switch":{"at":1000,"reason":"check_failed","probed":2,"answered":1,"millis":85,"result":"ok",
           "from":{"key":"de-1/hy2","node":"de-1","profile":"hysteria2","label":"Hysteria2","country":"DE","city":"Nuremberg"},
           "to":{"key":"de-1/reality","node":"de-1","profile":"vless_reality","label":"VLESS Reality","country":"DE","city":"Nuremberg"}},
         "settings_apply":{"at":2000,"result":"failed","code":"tun_establish_failed"},
         "blocking":{"active":true,"all_except":false,"apps":3,"kill_switch":true},
         "hold":{"reason":"pause","mode":"blocked"}}
        """.trimIndent(),
    )

    @Test
    fun enginesAsTheServiceLogsThem() {
        // Та же форма, что `Mobile.engines()` пишет в строку `vpn service created: ... engines=[...]`.
        val e = enginesOf(
            JSONArray(
                """[{"name":"sing-box","engines":["sing-box"],"profiles":[],"module":"github.com/sagernet/sing-box",
                "version":"v1.14.3","license":"GPL-3.0-or-later","built":true},
                {"name":"xray","engines":["xray"],"profiles":[],"module":"github.com/xtls/xray-core","version":"v1.260327.0",
                "license":"MPL-2.0","built":true,"takes":[{"engine":"sing-box","profile":"xhttp","networks":["tcp"],"reason":"r"}]},
                {"name":"amneziawg","engines":["amneziawg","wireguard"],"profiles":[],"module":"m","version":"v3.1.20260828",
                "license":"MIT","built":false}]""",
            ),
        )
        assertEquals(listOf("sing-box", "xray", "amneziawg"), e.map { it.name })
        assertEquals("v1.260327.0", e[1].version)
        assertEquals(listOf(true, true, false), e.map { it.built })
    }

    @Test
    fun statusWithAutoDetails() {
        val s = statusOf(VpnState.Connected(500), view, serviceBound = true)
        assertEquals(VpnStateKind.CONNECTED, s.state)
        assertEquals(500L, s.connectedSinceMillis)
        assertEquals("de-1/reality", s.current)
        assertTrue(s.placePinned && s.revertible)
        assertFalse(s.protocolPinned)
        assertEquals(listOf(true, false, null), s.variants.map { it.probeOk })
        assertEquals(85L, s.variants[0].probeMillis)
        assertEquals("probe_failed", s.variants[1].probeCode)
        assertEquals("Hysteria2", s.lastSwitch!!.fromLabel)
        assertEquals("check_failed", s.lastSwitch!!.reason)
        assertEquals(2000L, s.settingsApply!!.atMillis)
        assertEquals("failed", s.settingsApply!!.result)
        assertEquals("tun_establish_failed", s.settingsApply!!.code)
        assertTrue(s.blocking!!.active && s.blocking!!.killSwitch)
        assertEquals(3L, s.blocking!!.apps)
        assertNull(s.blocking!!.problem)
        assertEquals("pause", s.hold!!.reason)
        assertEquals("blocked", s.hold!!.mode)
    }

    @Test
    fun failedWithNewActionsAndNoDetails() {
        val s = statusOf(VpnState.Failed("protocol_not_responding", Action.PICK_PROTOCOL), null, serviceBound = false)
        assertEquals(ManualAction.PICK_PROTOCOL, s.action)
        assertEquals("protocol_not_responding", s.errorCode)
        assertTrue(s.variants.isEmpty())
        assertNull(s.current)
        assertNull(s.settingsApply)
        assertNull(s.blocking)
        assertNull(s.hold)
        assertFalse(s.handedOver)
        assertEquals(ManualAction.PICK_PLACE_AUTO, Action.PICK_PLACE_AUTO.toManual())
    }

    /** VPN передан другому приложению: «не подключено» без ошибки, с отметкой передачи и блокировкой, которая не действует. */
    @Test
    fun handedOverIsNotAFailure() {
        val s = statusOf(
            VpnState.Disconnected,
            JSONObject(
                """{"variants":[],"handed_over":true,
                "blocking":{"active":false,"all_except":true,"apps":0,"kill_switch":true,"problem":"block_vpn_revoked"}}""",
            ),
            serviceBound = true,
        )
        assertEquals(VpnStateKind.DISCONNECTED, s.state)
        assertNull(s.errorCode)
        assertTrue(s.handedOver)
        assertEquals("block_vpn_revoked", s.blocking!!.problem)
        assertFalse(statusOf(VpnState.Disconnected, JSONObject("""{"variants":[]}"""), serviceBound = true).handedOver)
    }

    @Test
    fun feedStateAndSource() {
        val f = feedStateOf(byteArrayOf(1), JSONObject("""{"etag":"\"e1\"","fetched_at":5,"from_cache":true,"error":"network","client_update":140,"via_reserve":true}"""))
        assertEquals("\"e1\"", f.etag)
        assertEquals(140L, f.clientUpdate)
        assertTrue(f.fromCache && f.viaReserve)
        assertEquals("network", f.errorCode)
        val empty = feedStateOf(null, JSONObject("""{"from_cache":false}"""))
        assertNull(empty.body)
        assertNull(empty.errorCode)
        val src = JSONObject(sourceJson(FeedSource("https://s/sub/t", 11, listOf("https://a"), "UA", 20, 10)))
        assertEquals(11L, src.getLong("device_id"))
        assertEquals("https://a", src.getJSONArray("sub_endpoints").getString(0))
        assertEquals(1, switchesOf(JSONArray().put(view.getJSONObject("last_switch"))).size)
    }

    @Test
    fun blockCheckAndPendingReports() {
        val st = statusOf(VpnState.Failed("no_working_endpoint", Action.RETRY), JSONObject().put("variants", JSONArray())
            .put("block_check", JSONObject().put("verdict", "ip_port").put("at", 5L).put("key", "de-1/trojan")
                .put("label", "Trojan").put("country", "DE").put("city", "Nuremberg")), serviceBound = true)
        assertEquals("ip_port", st.blockCheck?.verdict)
        assertEquals("Trojan", st.blockCheck?.label)
        assertNull(statusOf(VpnState.Disconnected, null, serviceBound = true).blockCheck)
        val checks = JSONArray()
        for (i in 1..6) checks.put(JSONObject().put("check", i).put("result", if (i == 6) "frozen" else "ok").put("ms", 10L))
        val reports = blockReportsOf(JSONArray().put(JSONObject().put("report_id", "r-1").put("checked_at", 7L)
            .put("network_type", "mobile").put("node", "de-1").put("endpoint_id", "trojan").put("profile", "trojan")
            .put("checks", checks).put("verdict", "throttling").put("fallback", "")))
        assertEquals(1, reports.size)
        assertEquals("throttling", reports[0].verdict)
        assertEquals(6, reports[0].checks.size)
        assertEquals("frozen", reports[0].checks[5].result)
        assertEquals(10L, reports[0].checks[0].ms)
    }
}
