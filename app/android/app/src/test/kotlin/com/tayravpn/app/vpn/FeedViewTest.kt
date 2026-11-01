package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FeedViewTest {
    private val log = mutableListOf<Pair<String, String>>()

    private fun summary(minutes: Int = 1, protocol: String = "trojan") = """
        {"active":true,"vpn_blocked":false,"over_device_limit":false,"pinned":true,"pin_unavailable":false,
         "choice_protocol":"$protocol","choice_country":"DE","choice_city":"Nuremberg","update_minutes":$minutes,
         "fingerprint":"0123456789abcdef0123456789abcdef","settings_fingerprint":"fedcba9876543210fedcba9876543210","notices":["engine_unknown de-1/x"],
         "endpoints":[
           {"key":"de-1/trojan-ws","node":"de-1","country":"DE","city":"Nuremberg","city_local":{"ru":"Нюрнберг"},
            "endpoint_id":"trojan-ws","profile":"trojan","profile_label":"Trojan","engine":"xray","choice":true,
            "choice_place":true,"choice_protocol":true,"status":""},
           {"key":"de-1/awg","node":"de-1","country":"DE","city":"Nuremberg","endpoint_id":"awg","profile":"amneziawg",
            "profile_label":"AmneziaWG","engine":"","choice":false,"choice_place":true,"choice_protocol":false,
            "status":"device_key_required"}
         ]}
    """.trimIndent()

    @Test
    fun parsesTheCoreSummary() {
        val v = FeedView.parse(byteArrayOf(1), "\"e1\"", summary(), { l, m -> log += l to m })
        assertEquals(DeviceChoice("trojan", "DE", "Nuremberg"), v.choice)
        assertEquals(listOf("de-1/trojan-ws"), allowed(v.variants).map { it.key })
        assertEquals("Нюрнберг", v.variant("de-1/trojan-ws")!!.cityFor("ru"))
        assertEquals("device_key_required", v.variant("de-1/awg")!!.status)
        assertEquals(1, v.updateMinutes)
        assertEquals("fedcba9876543210fedcba9876543210", v.settingsFingerprint)
        assertEquals(listOf("engine_unknown de-1/x"), v.notices)
        assertTrue(log.isEmpty())
    }

    @Test
    fun outOfRangeUpdateMinutesAndMissingProtocolAreVisible() {
        val v = FeedView.parse(byteArrayOf(1), null, summary(minutes = 0, protocol = ""), { l, m -> log += l to m })
        assertEquals(FeedView.MIN_UPDATE_MINUTES, v.updateMinutes)
        assertTrue(v.choice.protocolAuto)
        assertEquals(2, log.count { it.first == "warn" })
    }
}
