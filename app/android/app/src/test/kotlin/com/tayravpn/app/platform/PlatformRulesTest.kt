package com.tayravpn.app.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PlatformRulesTest {
    @Test
    fun deviceNameJoinsMakerAndModelWithoutRepeats() {
        assertEquals("Google Pixel 8", DeviceNames.of("Google", "Pixel 8"))
        assertEquals("Samsung SM-S918B", DeviceNames.of("samsung", "SM-S918B"))
        assertEquals("Xiaomi 23078PND5G", DeviceNames.of("Xiaomi", "Xiaomi 23078PND5G"))
        assertEquals("OnePlus CPH2449", DeviceNames.of("OnePlus", "OnePlus CPH2449"))
        assertEquals("Android", DeviceNames.of("", " "))
        assertEquals("Nokia", DeviceNames.of("nokia", null))
        assertEquals(DeviceNames.MAX_LEN, DeviceNames.of("Maker", "M".repeat(100)).length)
    }

    @Test
    fun onlyHttpsViewIntentsAreLinks() {
        val link = "https://app.tayravpn.net/app-return/payment?payment=3"
        assertEquals(link, AppLinks.linkOf("android.intent.action.VIEW", link))
        assertNull(AppLinks.linkOf("android.intent.action.MAIN", link))
        assertNull(AppLinks.linkOf("android.intent.action.VIEW", "http://app.tayravpn.net/app-return/payment"))
        assertNull(AppLinks.linkOf("android.intent.action.VIEW", null))
    }

    @Test
    fun countryNamesInTheInterfaceLanguage() {
        val ru = CountryNames.of(listOf("DE", "fi", "QX", "bad"), "ru")
        assertEquals("Германия", ru["DE"])
        assertEquals("Финляндия", ru["fi"])
        assertNull(ru["QX"])
        assertNull(ru["bad"])
        assertEquals("Germany", CountryNames.of(listOf("DE"), "en")["DE"])
    }

    @Test
    fun appChoiceHidesOwnPackageAndSortsByLabel() {
        val own = "com.tayravpn.app"
        val list = AppChoice.visible(
            listOf(
                AppEntry("org.telegram.messenger", "Telegram", system = false, launcher = true),
                AppEntry(own, "Tayra VPN", system = false, launcher = true),
                AppEntry("com.android.chrome", "chrome", system = false, launcher = true),
                AppEntry("com.example.b", "Bank", system = false, launcher = true),
                AppEntry("com.example.a", "Bank", system = false, launcher = true),
                AppEntry("com.android.phone", "", system = true, launcher = false),
                AppEntry("org.telegram.messenger", "Telegram (copy)", system = false, launcher = true),
            ),
            own,
        )
        assertEquals(
            listOf("com.example.a", "com.example.b", "com.android.chrome", "com.android.phone", "org.telegram.messenger"),
            list.map { it.packageName },
        )
        // Пустое название — пакет; повтор пакета — первая запись.
        assertEquals("com.android.phone", list[3].label)
        assertEquals("Telegram", list[4].label)
    }

    @Test
    fun updatedSystemAppsAreNotSystem() {
        assertTrue(AppChoice.isSystem(flagSystem = true, flagUpdatedSystem = false))
        assertFalse(AppChoice.isSystem(flagSystem = true, flagUpdatedSystem = true))
        assertFalse(AppChoice.isSystem(flagSystem = false, flagUpdatedSystem = false))
    }

    @Test
    fun iconSizeIsBounded() {
        assertEquals(96, AppChoice.iconSize(96))
        assertEquals(AppChoice.MIN_ICON_PX, AppChoice.iconSize(0))
        assertEquals(AppChoice.MAX_ICON_PX, AppChoice.iconSize(10_000))
    }

    @Test
    fun privateDnsModeFromLinkProperties() {
        assertEquals(PRIVATE_DNS_STRICT, privateDnsMode("dns.google", true))
        assertEquals(PRIVATE_DNS_STRICT, privateDnsMode("dns.google", false))
        assertEquals(PRIVATE_DNS_OPPORTUNISTIC, privateDnsMode(null, true))
        assertEquals(PRIVATE_DNS_NONE, privateDnsMode(null, false))
        assertEquals(PRIVATE_DNS_NONE, privateDnsMode("", false))
    }
}
