package com.tayravpn.app.platform

import com.tayravpn.app.platform.CabinetTabs.Choice
import com.tayravpn.app.platform.CabinetTabs.Provider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CabinetTabsTest {
    private val chrome = Provider("com.android.chrome", twa = true)
    private val samsung = Provider("com.sec.android.app.sbrowser", twa = true)
    private val firefox = Provider("org.mozilla.firefox", twa = false)

    @Test
    fun defaultBrowserWithTwaIsUsed() {
        assertEquals(Choice.Twa(samsung.packageName, null), CabinetTabs.choose(samsung.packageName, listOf(chrome, samsung)))
    }

    @Test
    fun defaultBrowserWithoutTwaGivesWayToABrowserWithTwa() {
        val c = CabinetTabs.choose(firefox.packageName, listOf(firefox, chrome)) as Choice.Twa
        assertEquals(chrome.packageName, c.packageName)
        assertEquals("the default browser org.mozilla.firefox does not support Trusted Web Activities", c.note)
        val none = CabinetTabs.choose(null, listOf(firefox, chrome)) as Choice.Twa
        assertEquals("no default browser is set", none.note)
    }

    @Test
    fun noTwaAnywhereIsACustomTabInTheDefaultBrowser() {
        val other = Provider("com.example.browser", twa = false)
        val c = CabinetTabs.choose(firefox.packageName, listOf(other, firefox)) as Choice.CustomTab
        assertEquals(firefox.packageName, c.packageName)
        assertTrue(c.reason.startsWith("no browser supports Trusted Web Activities"))
        assertEquals(other.packageName, (CabinetTabs.choose(null, listOf(other, firefox)) as Choice.CustomTab).packageName)
    }

    @Test
    fun noCustomTabsServiceIsUnavailable() {
        assertEquals(Choice.Unavailable("no browser supports Custom Tabs"), CabinetTabs.choose("com.android.chrome", emptyList()))
    }

    @Test
    fun resolverIsNoDefaultBrowser() {
        assertNull(CabinetTabs.defaultBrowser("android"))
        assertNull(CabinetTabs.defaultBrowser(null))
        assertNull(CabinetTabs.defaultBrowser(""))
        assertEquals("com.android.chrome", CabinetTabs.defaultBrowser("com.android.chrome"))
    }

    @Test
    fun originIsHttpsHostAndOnlyAnOddPort() {
        assertEquals("https://app.tayravpn.net", CabinetTabs.origin("https://app.tayravpn.net/handoff#code=x&next=%2Fplans"))
        assertEquals("https://app.tayravpn.net", CabinetTabs.origin("https://APP.tayravpn.net:443/x"))
        assertEquals("https://app.example.net:8443", CabinetTabs.origin("https://app.example.net:8443/x"))
        assertNull(CabinetTabs.origin("http://app.tayravpn.net/x"))
        assertNull(CabinetTabs.origin("https:///x"))
        assertNull(CabinetTabs.origin("not a url"))
    }

    @Test
    fun relationshipVerdictGivesTheFallbackReason() {
        val o = "https://app.tayravpn.net"
        assertNull(CabinetTabs.relationshipReason(o, true))
        assertTrue(CabinetTabs.relationshipReason(o, false)!!.contains("/.well-known/assetlinks.json"))
        assertEquals(
            "the browser did not answer the $o relationship check in 5 s",
            CabinetTabs.relationshipReason(o, null),
        )
    }
}
