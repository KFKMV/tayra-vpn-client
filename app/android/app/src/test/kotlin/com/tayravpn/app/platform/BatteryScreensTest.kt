package com.tayravpn.app.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BatteryScreensTest {
    @Test
    fun samsungIsRecognisedWhateverTheCase() {
        assertTrue(BatteryScreens.isSamsung("samsung"))
        assertTrue(BatteryScreens.isSamsung(" Samsung "))
        assertFalse(BatteryScreens.isSamsung("Google"))
        assertFalse(BatteryScreens.isSamsung(null))
    }

    @Test
    fun samsungScreensAreTriedInOrderThenTheAppDetails() {
        assertEquals(2, BatteryScreens.SAMSUNG_BATTERY.size)
        assertTrue(BatteryScreens.SAMSUNG_BATTERY.all { it.first == "com.samsung.android.lool" })
        // Ответ интерфейсу — постоянные коды (что открыто), а не имена активностей.
        assertEquals("samsung_battery", BatteryScreens.OPENED_SAMSUNG)
        assertEquals("app_details", BatteryScreens.OPENED_APP_DETAILS)
    }
}
