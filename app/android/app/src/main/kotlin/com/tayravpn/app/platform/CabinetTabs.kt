package com.tayravpn.app.platform

import java.net.URI
import java.util.Locale

/**
 * Чистые правила кабинета в браузере (CabinetHost): какой браузер и как — TWA или Custom Tab — и причины запасных путей
 * для журнала. Без Android API — проверяются тестами на JVM (src/test). Описание — docs/07, «Кабинет: TWA и Custom Tab».
 */
object CabinetTabs {
    /** Ответ моста ([CabinetOpened.mode]). */
    const val TWA = "twa"
    const val CUSTOM_TAB = "custom_tab"
    const val NONE = "none"

    /**
     * Категория в intent-filter службы Custom Tabs у браузера, который умеет TWA (androidx.browser.trusted; так же
     * проверяет TwaProviderPicker в android-browser-helper). Есть у Chrome, Samsung Internet, Edge и других.
     */
    const val TWA_CATEGORY = "androidx.browser.trusted.category.TrustedWebActivities"

    /** Пакет системного окна выбора приложения: так resolveActivity отвечает, когда браузер по умолчанию не выбран. */
    const val RESOLVER_PACKAGE = "android"

    /** Сколько ждать подключения к службе Custom Tabs браузера; дольше — Custom Tab без сессии (строка в журнале). */
    const val CONNECT_TIMEOUT_MS = 3_000L

    /**
     * Сколько ждать ответа браузера о связи origin кабинета с приложением (`validateRelationship`): Chrome при первой
     * проверке читает /.well-known/assetlinks.json по сети, потом отвечает из кэша сразу. Дольше — Custom Tab.
     */
    const val VALIDATION_TIMEOUT_MS = 5_000L

    /** Браузер со службой Custom Tabs; [twa] — служба объявляет [TWA_CATEGORY]. */
    data class Provider(val packageName: String, val twa: Boolean)

    sealed interface Choice {
        /** Открыть TWA в [packageName]; [note] — почему не браузер по умолчанию (для журнала), null — он и есть. */
        data class Twa(val packageName: String, val note: String?) : Choice

        /** Запасной путь: Custom Tab в [packageName], [reason] — почему не TWA. */
        data class CustomTab(val packageName: String, val reason: String) : Choice

        /** Браузера с Custom Tabs нет: мост ничего не открывает, интерфейс открывает адрес как раньше (url_launcher). */
        data class Unavailable(val reason: String) : Choice
    }

    /** Браузер по умолчанию по ответу resolveActivity: окно выбора ([RESOLVER_PACKAGE]) или пусто — не выбран. */
    fun defaultBrowser(resolvedPackage: String?): String? =
        resolvedPackage?.takeUnless { it.isBlank() || it == RESOLVER_PACKAGE }

    /**
     * Выбор браузера, как у android-browser-helper: браузер по умолчанию с TWA — он; нет — первый браузер с TWA
     * (обычно Chrome; причина — в [Choice.Twa.note]); TWA нет ни у кого — Custom Tab в браузере по умолчанию (или первом
     * со службой Custom Tabs); служб Custom Tabs нет — [Choice.Unavailable].
     */
    fun choose(defaultBrowser: String?, providers: List<Provider>): Choice {
        val all = providers.distinctBy { it.packageName }
        if (all.isEmpty()) return Choice.Unavailable("no browser supports Custom Tabs")
        val def = all.firstOrNull { it.packageName == defaultBrowser }
        if (def != null && def.twa) return Choice.Twa(def.packageName, null)
        val twa = all.firstOrNull { it.twa }
        if (twa != null) {
            val note = if (defaultBrowser == null) "no default browser is set"
            else "the default browser $defaultBrowser does not support Trusted Web Activities"
            return Choice.Twa(twa.packageName, note)
        }
        val tab = def ?: all.first()
        return Choice.CustomTab(tab.packageName, "no browser supports Trusted Web Activities (${tab.packageName} has Custom Tabs only)")
    }

    /**
     * Origin адреса для `validateRelationship` (`https://host[:port]`, порт — только нестандартный); не https или без
     * хоста — null (TWA только для https, интерфейс открывает так лишь адрес кабинета).
     */
    fun origin(url: String): String? {
        val u = try {
            URI(url)
        } catch (e: java.net.URISyntaxException) {
            return null
        }
        if (!u.scheme.equals("https", ignoreCase = true)) return null
        val host = u.host?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() } ?: return null
        return if (u.port == -1 || u.port == 443) "https://$host" else "https://$host:${u.port}"
    }

    /**
     * Причина Custom Tab по ответу браузера о связи [origin] с приложением: true — связь подтверждена, причины нет (TWA);
     * false — не подтверждена; null — браузер не ответил за [VALIDATION_TIMEOUT_MS].
     */
    fun relationshipReason(origin: String, verified: Boolean?): String? = when (verified) {
        true -> null
        false -> "the browser did not verify $origin for this app: /.well-known/assetlinks.json is missing or lists " +
            "another signing certificate (a debug build is signed by another key)"
        null -> "the browser did not answer the $origin relationship check in ${VALIDATION_TIMEOUT_MS / 1000} s"
    }
}
