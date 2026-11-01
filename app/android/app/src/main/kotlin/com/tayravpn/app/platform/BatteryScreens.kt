package com.tayravpn.app.platform

/** Экраны батареи (чистые правила — тесты на JVM). */
object BatteryScreens {
    const val OPENED_SAMSUNG = "samsung_battery"
    const val OPENED_APP_DETAILS = "app_details"

    /** Экран батареи Samsung «Обслуживание устройства»: One UI 3+ и более старые (на телефоне не проверено, в плане). */
    val SAMSUNG_BATTERY = listOf(
        "com.samsung.android.lool" to "com.samsung.android.sm.battery.ui.BatteryActivity",
        "com.samsung.android.lool" to "com.samsung.android.sm.ui.battery.BatteryActivity",
    )

    fun isSamsung(manufacturer: String?): Boolean = manufacturer.orEmpty().trim().equals("samsung", ignoreCase = true)
}
