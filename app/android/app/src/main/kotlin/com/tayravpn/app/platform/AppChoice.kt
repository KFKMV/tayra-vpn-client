package com.tayravpn.app.platform

// Отбор установленных приложений для настройки «Список приложений» (PlatformHost.installedApps): чистые правила без
// Android API — проверяются тестами на JVM (src/test, PlatformRulesTest).

/** Установленное приложение до отбора (чистые данные — для правил [AppChoice] и тестов на JVM). */
data class AppEntry(val packageName: String, val label: String, val system: Boolean, val launcher: Boolean)

object AppChoice {
    /** Значок не меньше 16 и не больше 512 пикселей: запрос вне этих границ — ошибка интерфейса, не повод для 4K PNG. */
    const val MIN_ICON_PX = 16
    const val MAX_ICON_PX = 512

    /**
     * Системное — то, что пришло с прошивкой и не обновлялось из магазина. Обновлённые системные (Chrome, YouTube из
     * Google Play) пользователь видит как обычные приложения и выбирает чаще всего, поэтому они не скрываются.
     */
    fun isSystem(flagSystem: Boolean, flagUpdatedSystem: Boolean): Boolean = flagSystem && !flagUpdatedSystem

    /**
     * Что показать: без самого приложения (оно всегда в VPN — TayraVpnService.appsFor: запросы к API идут через
     * туннель; отметка ничего бы не изменила и только запутала), без повторов, по названию без учёта регистра, при
     * равных названиях — по пакету. Пустое название — пакет.
     */
    fun visible(entries: List<AppEntry>, ownPackage: String): List<AppEntry> =
        entries.asSequence()
            .filter { it.packageName != ownPackage }
            .distinctBy { it.packageName }
            .map { if (it.label.isBlank()) it.copy(label = it.packageName) else it }
            .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER, AppEntry::label).thenBy { it.packageName })
            .toList()

    /** Размер значка в пикселях в границах [MIN_ICON_PX]..[MAX_ICON_PX]. */
    fun iconSize(requested: Long): Int = requested.coerceIn(MIN_ICON_PX.toLong(), MAX_ICON_PX.toLong()).toInt()
}
