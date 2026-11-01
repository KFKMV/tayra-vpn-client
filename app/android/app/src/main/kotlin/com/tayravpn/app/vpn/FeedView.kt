package com.tayravpn.app.vpn

import org.json.JSONObject

/**
 * Лента глазами службы: сводка ядра (Mobile.inspectFeed — без адресов, ключей и UUID) и тело как есть (для запуска
 * туннеля). [fingerprint] — отпечаток подключений без порядка и выбора: тот же — туннель перезапускать не нужно.
 * [settingsFingerprint] — отпечаток настроек устройства (settings без protocol, ядро): другой — служба применила новые
 * настройки и сообщает это интерфейсу («Настройки применены»); "" — у ленты нет settings.
 */
class FeedView(
    val body: ByteArray,
    val etag: String?,
    val variants: List<Variant>,
    val choice: DeviceChoice,
    val fingerprint: String,
    val settingsFingerprint: String,
    val updateMinutes: Int,
    val notices: List<String>,
) {
    fun variant(key: String?): Variant? = key?.let { k -> variants.firstOrNull { it.key == k } }

    override fun toString(): String = "FeedView(${variants.size} endpoints, choice ${choice.protocol}/${if (choice.placeAuto) "auto" else "place"})"

    companion object {
        /** Пределы опроса ленты, мин: чаще раза в минуту панель не обновляет ETag (VPN-system docs/18), реже суток — не нужно. */
        const val MIN_UPDATE_MINUTES = 1
        const val MAX_UPDATE_MINUTES = 1440

        /**
         * Сводка ядра [summary] (JSON FeedSummary). update_minutes вне [MIN_UPDATE_MINUTES]..[MAX_UPDATE_MINUTES] —
         * ближайший предел со строкой `warn` (лента такого не отдаёт; значение не подставляется молча).
         */
        fun parse(body: ByteArray, etag: String?, summary: String, log: LogSink): FeedView {
            val o = JSONObject(summary)
            val eps = o.getJSONArray("endpoints")
            val variants = List(eps.length()) { i ->
                val e = eps.getJSONObject(i)
                val local = e.optJSONObject("city_local")
                Variant(
                    key = e.getString("key"),
                    node = e.getString("node"),
                    country = e.getString("country"),
                    city = e.getString("city"),
                    profile = e.getString("profile"),
                    label = e.getString("profile_label"),
                    choicePlace = e.getBoolean("choice_place"),
                    choiceProtocol = e.getBoolean("choice_protocol"),
                    status = e.getString("status"),
                    cityLocal = local?.keys()?.asSequence()?.associateWith { local.getString(it) } ?: emptyMap(),
                )
            }
            val raw = o.getInt("update_minutes")
            val minutes = raw.coerceIn(MIN_UPDATE_MINUTES, MAX_UPDATE_MINUTES)
            if (minutes != raw) log("warn", "feed update_minutes $raw is out of $MIN_UPDATE_MINUTES..$MAX_UPDATE_MINUTES: using $minutes")
            val notices = o.getJSONArray("notices")
            var protocol = o.getString("choice_protocol")
            if (protocol.isEmpty()) {
                // Лента всегда несёт choice.protocol; нет его — «Авто» (как у панели по умолчанию), строкой в журнале.
                log("warn", "feed choice has no protocol: treated as auto")
                protocol = DeviceChoice.PROTOCOL_AUTO
            }
            return FeedView(
                body = body,
                etag = etag,
                variants = variants,
                choice = DeviceChoice(
                    protocol = protocol,
                    country = o.getString("choice_country"),
                    city = o.getString("choice_city"),
                ),
                fingerprint = o.getString("fingerprint"),
                settingsFingerprint = o.getString("settings_fingerprint"),
                updateMinutes = minutes,
                notices = List(notices.length()) { notices.getString(it) },
            )
        }
    }
}
