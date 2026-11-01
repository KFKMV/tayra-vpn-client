package com.tayravpn.app.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException

// Подбор «Авто» службы :vpn (план #91, Ф1-4 и Ф2-5; VPN-system docs/19, «Главный экран», «Подбор варианта»). Чистый
// Kotlin без Android и без сети: правила проверяют unit-тесты на JVM (AutoSelectorTest). Замеры делает служба
// (Tunnel.probe — реальный HTTP-запрос через вход), здесь — только что с ними делать.
//
// Правила (docs/07-configuration.md, «Подбор «Авто»»):
//   - вариант — вход ленты; подключаться можно к входам выбора устройства (choice_place и choice_protocol ленты; при
//     «Авто» лента отмечает все), которые сборка может запустить;
//   - полный замер — в пределах бюджета ([BudgetedProbe]): уровень 1 — по одному входу у первых нод ленты, уровень 2 —
//     все протоколы у лучших из них, общий предел; панель протоколов — по входу на протокол ([PanelProbe]); после
//     отказа (не по действию пользователя) — со случайной задержкой ([selectSpreadMillis]);
//   - сначала пробуется последний работавший вариант, без него (первый запуск) — полный замер и самый быстрый; есть
//     свежий полный замер этой сети, а последний работавший в нём заметно медленнее лучшего — сначала лучший
//     («самый быстрый», [startByFreshProbe]); во время работы на более быстрый не переходим — переход рвёт открытые
//     соединения, он — при следующем подключении ([fasterAfterFullProbe]);
//   - отказ текущего — после порога неудачных проверок подряд; протокол «Авто» — подбор: сначала другие протоколы того
//     же места, затем, если и место «Авто», другие места (с уведомлением); выбранное место — только внутри него;
//   - выбран протокол — переключения нет: отказ с кодом и действием «Авто» / «Другой протокол»;
//   - возврат на основной вариант — проверкой, не раньше паузы после перехода; основной снова отказал вскоре после
//     возврата — пауза удваивается (до предела).

/** Вариант подключения — вход ленты из сводки ядра (Mobile.inspectFeed), без адресов и ключей. */
data class Variant(
    /** «нода/id», как tunnel.Key ядра. */
    val key: String,
    val node: String,
    val country: String,
    val city: String,
    val profile: String,
    /** Подпись профиля из ленты («VLESS Reality»); имена протоколов не переводятся. */
    val label: String,
    /** Нода в выбранном месте (при месте «Авто» лента отмечает все). */
    val choicePlace: Boolean,
    /** Вход подходит под выбранный протокол (при «Авто» — все). */
    val choiceProtocol: Boolean,
    /** "" — эта сборка может запустить вход; иначе код (engine_not_built, device_key_required, …). */
    val status: String,
    /** Город на языках интерфейса (city_local ноды) — для уведомлений. */
    val cityLocal: Map<String, String> = emptyMap(),
) {
    val startable: Boolean get() = status.isEmpty()

    /** Под выбор устройства и запускается: к нему можно подключаться. */
    val chosen: Boolean get() = startable && choicePlace && choiceProtocol

    fun samePlace(o: Variant): Boolean = country == o.country && city == o.city

    /** Город на языке [lang]; перевода нет — английское название (правило VPN-system docs/02, «Город ноды»). */
    fun cityFor(lang: String): String = cityLocal[lang]?.takeIf { it.isNotEmpty() } ?: city
}

/** Выбор устройства из ленты (choice): протокол (значение настройки protocol) и место ("" — «Авто»). */
data class DeviceChoice(val protocol: String, val country: String, val city: String) {
    val protocolAuto: Boolean get() = protocol == PROTOCOL_AUTO
    val placeAuto: Boolean get() = country.isEmpty()

    companion object {
        const val PROTOCOL_AUTO = "auto"
    }
}

/** Итог замера варианта: [ok] — ответ 2xx через вход; [millis] — до заголовков ответа; [code] — код отказа. */
data class Probe(val ok: Boolean, val millis: Long?, val code: String?, val atMillis: Long)

/**
 * Параметры подбора — явные значения (docs/07-configuration.md, «Подбор «Авто»»); служба пишет их в журнал при
 * запуске ([describe]).
 */
data class AutoParams(
    /** Как часто в фоне проверяется текущий вариант (только он: трафик замеров — VPN-system docs/19). */
    val checkIntervalMillis: Long,
    /** Через сколько повторяется проверка после неудачной (пока порог не достигнут). */
    val checkRetryMillis: Long,
    /** Порог: столько неудачных проверок подряд — вариант считается отказавшим. */
    val failsBeforeSwitch: Int,
    /** Пауза: возврат на основной вариант — не раньше, чем через столько после перехода. */
    val returnPauseMillis: Long,
    /** Предел паузы: основной отказывает снова вскоре после возврата — пауза удваивается до этого значения. */
    val returnPauseMaxMillis: Long,
    /** Сколько замеров идёт одновременно при полном замере. */
    val probeParallel: Int,
    /**
     * Полный замер «свежий» столько времени (и только в той же сети и на той же ленте): при подключении по нему решается,
     * начинать ли с последнего работавшего варианта или с заметно более быстрого ([startByFreshProbe]).
     */
    val freshProbeMillis: Long,
    /** «Заметно быстрее» — на столько миллисекунд быстрее… ([noticeablyFaster]) */
    val fasterGainMillis: Long,
    /** …и во столько раз (оба условия сразу). */
    val fasterRatio: Double,
    /** Сколько самых быстрых вариантов перечисляет итог полного замера в журнале. */
    val probeSummaryTop: Int,
    /**
     * Бюджет полного замера ([BudgetedProbe]), уровень 1: столько нод (первых по порядку ленты, place_order сервера)
     * меряется по одному входу; ни одна не ответила — следующая порция того же размера.
     */
    val probeLevel1Nodes: Int,
    /** Уровень 2: у стольких лучших нод уровня 1 меряются все протоколы. */
    val probeLevel2Nodes: Int,
    /** Предел замеров на один полный замер (все уровни и порции вместе). */
    val probeBudget: Int,
    /**
     * Разброс: полный замер после отказа (не по действию пользователя, [selectSpreadMillis]) начинается со случайной
     * задержки от 0 до этого значения; 0 — без разброса.
     */
    val probeSpreadMaxMillis: Long,
) {
    init {
        require(checkIntervalMillis > 0 && checkRetryMillis > 0) { "check intervals must be positive" }
        require(failsBeforeSwitch >= 1) { "failsBeforeSwitch must be at least 1" }
        require(returnPauseMillis > 0 && returnPauseMaxMillis >= returnPauseMillis) { "bad return pause" }
        require(probeParallel >= 1) { "probeParallel must be at least 1" }
        require(freshProbeMillis > 0) { "freshProbeMillis must be positive" }
        require(fasterGainMillis >= 0 && fasterRatio >= 1.0) { "bad faster thresholds" }
        require(probeSummaryTop >= 1) { "probeSummaryTop must be at least 1" }
        require(probeLevel1Nodes >= 1 && probeLevel2Nodes >= 1) { "probe levels need at least one node" }
        require(probeBudget >= probeLevel1Nodes) { "probeBudget must hold at least one level 1 portion" }
        require(probeSpreadMaxMillis >= 0) { "probeSpreadMaxMillis must not be negative" }
    }

    fun describe(): String =
        "check_interval_s=${checkIntervalMillis / 1000} check_retry_s=${checkRetryMillis / 1000} " +
            "fails_before_switch=$failsBeforeSwitch return_pause_s=${returnPauseMillis / 1000} " +
            "return_pause_max_s=${returnPauseMaxMillis / 1000} probe_parallel=$probeParallel " +
            "fresh_probe_min=${freshProbeMillis / 60_000} faster_gain_ms=$fasterGainMillis faster_ratio=$fasterRatio " +
            "probe_summary_top=$probeSummaryTop probe_level1_nodes=$probeLevel1Nodes " +
            "probe_level2_nodes=$probeLevel2Nodes probe_budget=$probeBudget probe_spread_max_s=${probeSpreadMaxMillis / 1000}"

    companion object {
        /**
         * Значения по умолчанию (docs/07): проверка раз в минуту — отказ виден за 1–1,5 мин при пороге 2 (одна потеря
         * замера переключения не вызывает); повтор через 10 с; возврат на основной не раньше 10 мин, при повторных
         * отказах основного — до 1 ч; 4 замера одновременно (полный замер десятка вариантов — за 2–3 срока замера).
         * «Самый быстрый» (полевой отчёт 0.1.5, 27.10.2026): полный замер свежий 30 мин — за это время сеть обычно та же;
         * заметно быстрее — на 150 мс и в 1,5 раза: так шум одного замера (десятки мс) и разница 40 → 70 мс переходов
         * не вызывают, а 850 → 300 мс — вызывает; в журнале — 5 лучших.
         * Бюджет замеров (27.10.2026; расчёт — docs/07, «Бюджет замеров»): уровень 1 — 4 ноды, как замеров одновременно
         * (одна волна — один срок замера); уровень 2 — 2 лучшие ноды (есть запасная нода со всеми протоколами, если лучшая
         * откажет); предел 12 — ровно 4 + 2 × 4 при 5 протоколах, при любом числе нод. Разброс 0–10 с: отказ и так
         * замечается за 1–1,5 мин, 10 с к этому — немного, а запуски клиентов общего сбоя расходятся.
         */
        val DEFAULT = AutoParams(
            checkIntervalMillis = 60_000,
            checkRetryMillis = 10_000,
            failsBeforeSwitch = 2,
            returnPauseMillis = 600_000,
            returnPauseMaxMillis = 3_600_000,
            probeParallel = 4,
            freshProbeMillis = 30 * 60_000L,
            fasterGainMillis = 150,
            fasterRatio = 1.5,
            probeSummaryTop = 5,
            probeLevel1Nodes = 4,
            probeLevel2Nodes = 2,
            probeBudget = 12,
            probeSpreadMaxMillis = 10_000,
        )
    }
}

/**
 * Переподключение при смене или потере сети под туннелем (docs/07-configuration.md, «Смена сети»): явные значения,
 * служба пишет их в журнал при запуске ([describe]).
 */
data class ReconnectParams(
    /** Сколько ждать новую сеть, когда сети нет; TUN всё это время поднят. Не дождались — отказ network_unavailable. */
    val networkWaitMillis: Long,
    /** Сколько проверок текущего варианта на новой сети, прежде чем он считается неответившим. */
    val probeAttempts: Int,
    /** Пауза между этими проверками (новая сеть первые секунды часто ещё не пропускает трафик). */
    val probeIntervalMillis: Long,
) {
    init {
        require(networkWaitMillis > 0) { "networkWaitMillis must be positive" }
        require(probeAttempts >= 1) { "probeAttempts must be at least 1" }
        require(probeIntervalMillis > 0) { "probeIntervalMillis must be positive" }
    }

    fun describe(): String =
        "reconnect_network_wait_s=${networkWaitMillis / 1000} reconnect_probe_attempts=$probeAttempts " +
            "reconnect_probe_interval_s=${probeIntervalMillis / 1000}"

    companion object {
        /**
         * По умолчанию (docs/07): сеть ждём до 15 мин (переход между Wi-Fi и LTE, лифт, метро — TUN держится, трафик
         * не уходит мимо VPN); на новой сети — 3 проверки через 5 с (с замером до 10 с каждая — до ~45 с, пока LTE
         * поднимается).
         */
        val DEFAULT = ReconnectParams(networkWaitMillis = 900_000, probeAttempts = 3, probeIntervalMillis = 5_000)
    }
}

/**
 * Решение после проверки текущего варианта на новой сети ([attempt] — номер этой проверки, с 1). Проверки
 * переподключения в счёт отказов ([SwitchGuard.failsInRow], fails_before_switch) не идут: отказ протокола — только
 * после [ReconnectParams.probeAttempts] неудач на сети, которая уже есть.
 */
sealed interface ReconnectDecision {
    /** Ответил: снова подключено, тот же вариант. */
    data object Restored : ReconnectDecision

    /** Не ответил, попытки остались: следующая [attempt] через [delayMillis]. */
    data class ProbeAgain(val attempt: Int, val delayMillis: Long) : ReconnectDecision

    /** Протокол «Авто»: подбор другого варианта на новой сети. */
    data object Select : ReconnectDecision

    /** Протокол выбран вручную: отказ с кодом, пользователь выбирает (переключения нет). */
    data class Fail(val failure: SelectFailure) : ReconnectDecision

    /** Как [CheckDecision.ApplyNewerFeed]: новейшая лента — с «Авто», подбор по ней. */
    data object ApplyNewerFeed : ReconnectDecision
}

fun afterReconnectProbe(
    attempt: Int,
    ok: Boolean,
    params: ReconnectParams,
    choice: DeviceChoice,
    latest: DeviceChoice? = null,
): ReconnectDecision = when {
    ok -> ReconnectDecision.Restored
    attempt < params.probeAttempts -> ReconnectDecision.ProbeAgain(attempt + 1, params.probeIntervalMillis)
    newerFeedIsAuto(choice, latest) -> ReconnectDecision.ApplyNewerFeed
    !choice.protocolAuto -> ReconnectDecision.Fail(SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL))
    else -> ReconnectDecision.Select
}

/** Отказ подбора: код (docs/05-errors.md) и что предложить пользователю. */
data class SelectFailure(val code: String, val action: Action)

/** Коды отказов подбора — описаны в docs/05-errors.md. */
object AutoCodes {
    /** Выбран протокол, и он не отвечает: переключения нет — «Авто» или другой протокол. */
    const val PROTOCOL_NOT_RESPONDING = "protocol_not_responding"

    /** Выбрано место, и ни один его вариант не отвечает: в другую страну служба сама не уходит — предложение «Авто». */
    const val PLACE_NOT_RESPONDING = "place_not_responding"

    /** Место и протокол «Авто», и не отвечает ни один вариант. */
    const val NO_WORKING_ENDPOINT = "no_working_endpoint"

    /** В ленте нет ни одного входа под выбор устройства (ни один не запускается этой сборкой или их нет). */
    const val NO_USABLE_ENDPOINT = "no_usable_endpoint"
}

/** Почему сменился вариант — для журнала переключений и уведомления. */
enum class SwitchReason(val code: String) {
    /** Подключение: последний работавший вариант ответил. */
    CONNECT_LAST_WORKING("connect_last_working"),

    /** Подключение: самый быстрый по замеру (протокол — «Авто»). */
    CONNECT_FASTEST("connect_fastest"),

    /**
     * Подключение: протокол выбран вручную — вариант этого протокола (самый быстрый из его мест, если место — «Авто»).
     * Отдельная причина: «самый быстрый вариант» вводил бы в заблуждение, протокол выбирал не подбор.
     */
    CONNECT_MANUAL("connect_manual"),

    /**
     * Попытка подключения не удалась до замеров или без них: ленты нет, сети нет, туннель не запустился, отказ в
     * интерфейсе до команды службе. Вариант (если был) — в «на что», код — в результате.
     */
    CONNECT_FAILED("connect_failed"),

    /** Текущий не ответил [AutoParams.failsBeforeSwitch] проверок подряд. */
    CHECK_FAILED("check_failed"),

    /** Основной вариант снова передаёт данные — возврат (Ф2-5). */
    PRIMARY_BACK("primary_back"),

    /** Пользователь нажал «Вернуть». */
    USER_REVERT("user_revert"),

    /** Выбор устройства в ленте сменился (место или протокол): текущий под него не подходит. */
    CHOICE_CHANGED("choice_changed"),

    /** Новая лента: текущего варианта в ней нет или туннель запущен заново. */
    FEED_CHANGED("feed_changed"),

    /**
     * Сеть под туннелем сменилась или пропала: ядро перенесено на новую сеть, текущий вариант проверен заново
     * (ответил — «ok», не ответил при закреплённом протоколе или сети не дождались — код отказа).
     */
    NETWORK_CHANGED("network_changed"),

    /**
     * Итог проверок блокировки входа (BlockChecks.kt): «с чего» — проверенный вход, «на что» — вариант, через который
     * подключено в момент итога (нет — ни через какой), результат — код `block_<вывод>` (docs/05-errors.md). Не
     * переключение: «последним переходом» интерфейса эта запись не становится.
     */
    BLOCK_CHECK("block_check"),
}

/** Причина подключения по замеру: протокол выбран вручную — [SwitchReason.CONNECT_MANUAL], «Авто» — самый быстрый. */
fun connectReason(choice: DeviceChoice): SwitchReason =
    if (choice.protocolAuto) SwitchReason.CONNECT_FASTEST else SwitchReason.CONNECT_MANUAL

/**
 * Кандидаты полного замера: запускаемые входы выбранного места (при месте «Авто» — все), все протоколы. Меряются не все,
 * а в пределах бюджета ([BudgetedProbe], [PanelProbe]).
 */
fun probeSet(variants: List<Variant>): List<Variant> = variants.filter { it.startable && it.choicePlace }

/** Варианты, к которым можно подключаться (выбор устройства и запускаются), в порядке ленты. */
fun allowed(variants: List<Variant>): List<Variant> = variants.filter { it.chosen }

/**
 * Лучший работающий вариант из [allowed] по замерам [probes]: сначала не отложенные проверками блокировок ([avoid] —
 * входы, которых касается свежий вывод: тот же адрес при «IP или порт», то же имя, метка или зона при блокировке по
 * SNI; BlockChecks.kt, docs/07 «Проверки блокировок»), среди них рядом с [near] (то же место) — первыми, затем по
 * времени замера, при равенстве — по порядку ленты (порядок мест задаёт сервер, place_order; VPN-system docs/19).
 * [exclude] — не предлагать (отказавший текущий). Не проверенные и не прошедшие замер не предлагаются; отложенный, но
 * ответивший вариант предлагается, если других нет.
 */
fun best(
    variants: List<Variant>,
    probes: Map<String, Probe>,
    near: Variant?,
    exclude: Set<String> = emptySet(),
    avoid: Set<String> = emptySet(),
): Variant? =
    allowed(variants).withIndex()
        .filter { (_, v) -> v.key !in exclude && probes[v.key]?.ok == true }
        .sortedWith(
            compareBy<IndexedValue<Variant>> { (_, v) -> if (v.key in avoid) 1 else 0 }
                .thenBy { (_, v) -> if (near != null && v.samePlace(near)) 0 else 1 }
                .thenBy { (_, v) -> probes[v.key]?.millis ?: Long.MAX_VALUE }
                .thenBy { it.index },
        )
        .firstOrNull()?.value

/**
 * Отказ, когда работающего варианта нет: выбран протокол — [AutoCodes.PROTOCOL_NOT_RESPONDING] («Авто» / «Другой
 * протокол»); выбрано место — [AutoCodes.PLACE_NOT_RESPONDING] (предложение «Авто»: в другую страну служба сама не
 * уходит); иначе — [AutoCodes.NO_WORKING_ENDPOINT] (повторить).
 */
fun noWorkingFailure(choice: DeviceChoice): SelectFailure = when {
    !choice.protocolAuto -> SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL)
    !choice.placeAuto -> SelectFailure(AutoCodes.PLACE_NOT_RESPONDING, Action.PICK_PLACE_AUTO)
    else -> SelectFailure(AutoCodes.NO_WORKING_ENDPOINT, Action.RETRY)
}

/**
 * Отказ до запуска туннеля, когда под выбор устройства не подходит ни один запускаемый вход. Есть вход выбора, который
 * эта сборка не запускает, — его код (engine_not_built — «Обновить приложение», device_key_required и др.); входов
 * выбора нет совсем — [AutoCodes.NO_USABLE_ENDPOINT] с действием по выбору (протокол — «Авто» / «Другой протокол»,
 * место — «Авто»).
 */
fun noneAllowedFailure(variants: List<Variant>, choice: DeviceChoice): SelectFailure {
    val blocked = variants.firstOrNull { it.choicePlace && it.choiceProtocol && !it.startable }
    if (blocked != null) return SelectFailure(blocked.status, actionFor(blocked.status))
    val action = when {
        !choice.protocolAuto -> Action.PICK_PROTOCOL
        !choice.placeAuto -> Action.PICK_PLACE_AUTO
        else -> Action.RETRY
    }
    return SelectFailure(AutoCodes.NO_USABLE_ENDPOINT, action)
}

/** С чего начать подключение: [tryFirst] — последний работавший (сначала замер только его), [start] — вход запуска. */
data class ConnectPlan(val start: Variant, val tryFirst: Variant?)

/**
 * План подключения: последний работавший вариант [lastWorking] под выбором устройства — первым (VPN-system docs/19:
 * «сначала пробуется последний работавший вариант, и только при отказе — подбор заново»); иначе — первый разрешённый
 * в порядке ленты (туннелю нужен выбранный вход при запуске), а самый быстрый выберет полный замер. Разрешённых нет —
 * null (вызывающий берёт [noneAllowedFailure]).
 */
fun connectPlan(variants: List<Variant>, lastWorking: String?): ConnectPlan? {
    val ok = allowed(variants)
    if (ok.isEmpty()) return null
    val last = ok.firstOrNull { it.key == lastWorking }
    return ConnectPlan(start = last ?: ok.first(), tryFirst = last)
}

// ---------- «Самый быстрый» (полевой отчёт 0.1.5, 27.10.2026; docs/07, «Подбор «Авто»», «Самый быстрый») ----------

/**
 * [candidate] мс заметно быстрее [current] мс: быстрее и на [AutoParams.fasterGainMillis], и в [AutoParams.fasterRatio]
 * раз. Оба условия — чтобы не переходить из-за шума замера (разница в десятки мс у быстрых вариантов) и из-за малой
 * доли у медленных (1000 → 900 мс).
 */
fun noticeablyFaster(current: Long, candidate: Long, p: AutoParams): Boolean =
    current - candidate >= p.fasterGainMillis && current.toDouble() >= candidate * p.fasterRatio

/**
 * Итог полного замера, сохранённый для следующего подключения ([FullProbeStore]): когда, в какой сети (номер сети
 * Android — Network.getNetworkHandle; тот же, пока сеть не переподключалась), на какой ленте (отпечаток подключений) и
 * замер каждого варианта ([millis] — ответившие, [failed] — не ответившие). Без адресов: только ключи входов.
 */
data class FullProbeRecord(
    val atMillis: Long,
    val network: String,
    val fingerprint: String,
    val millis: Map<String, Long>,
    val failed: Set<String>,
) {
    fun probes(): Map<String, Probe> =
        millis.mapValues { (_, m) -> Probe(true, m, null, atMillis) } + failed.associateWith { Probe(false, null, "probe_failed", atMillis) }

    fun toJson(): JSONObject = JSONObject()
        .put("at", atMillis).put("network", network).put("fingerprint", fingerprint)
        .put("millis", JSONObject().also { o -> for ((k, m) in millis) o.put(k, m) })
        .put("failed", JSONArray(failed.toList()))

    companion object {
        /** Не та форма — [JSONException]. */
        fun fromJson(o: JSONObject): FullProbeRecord {
            val m = o.getJSONObject("millis")
            val f = o.getJSONArray("failed")
            return FullProbeRecord(
                atMillis = o.getLong("at"),
                network = o.getString("network"),
                fingerprint = o.getString("fingerprint"),
                millis = m.keys().asSequence().associateWith { m.getLong(it) },
                failed = List(f.length()) { f.getString(it) }.toSet(),
            )
        }

        /**
         * Итог из замеров [probes] вариантов [keys] (полный замер и текущий): ответившие — с временем, не ответившие —
         * в [failed]; не замеренные — не входят.
         */
        fun of(atMillis: Long, network: String, fingerprint: String, keys: Collection<String>, probes: Map<String, Probe>): FullProbeRecord {
            val ok = mutableMapOf<String, Long>()
            val failed = mutableSetOf<String>()
            for (k in keys) {
                val p = probes[k] ?: continue
                val m = p.millis
                if (p.ok && m != null) ok[k] = m else if (!p.ok) failed += k
            }
            return FullProbeRecord(atMillis, network, fingerprint, ok, failed)
        }
    }
}

/**
 * Последний полный замер в файле службы (`noBackupFilesDir/vpn/full_probe.json`, docs/03): переживает перезапуск
 * процесса :vpn — следующее подключение часто идёт уже в новом процессе. Секретов нет (ключи входов и миллисекунды),
 * файл не шифруется. Не читается или испорчен — замера нет (строка `warn`), не записать — строка `error`, итог
 * остаётся в памяти. Не потокобезопасен: служба зовёт его с главного потока.
 */
class FullProbeStore(private val file: TextFile, private val log: LogSink) {
    private var loaded = false
    private var last: FullProbeRecord? = null

    fun last(): FullProbeRecord? {
        if (!loaded) {
            loaded = true
            last = try {
                file.read()?.let { FullProbeRecord.fromJson(JSONObject(it)) }
            } catch (e: IOException) {
                log("warn", "last full probe is not readable (${e.javaClass.simpleName}): the next connect starts with the last working endpoint")
                null
            } catch (e: JSONException) {
                log("warn", "last full probe is damaged: the next connect starts with the last working endpoint")
                null
            }
        }
        return last
    }

    fun save(r: FullProbeRecord) {
        loaded = true
        last = r
        try {
            file.write(r.toJson().toString())
        } catch (e: IOException) {
            log("error", "last full probe is not saved (${e.javaClass.simpleName}): it is used until the service restarts")
        }
    }
}

/**
 * С чего начать подключение по свежему полному замеру: [start] — заметно более быстрый вариант вместо последнего
 * работавшего (null — обычный порядок: последний работавший первым); [why] — причина для журнала (пишется всегда).
 */
data class FreshStart(val start: Variant?, val why: String)

/**
 * Правило «самый быстрый» при подключении (docs/07, «Подбор «Авто»»). Начать с лучшего варианта [best] прошлого полного
 * замера [record] вместо последнего работавшего [lastWorking], если замер свежий ([AutoParams.freshProbeMillis]), в
 * той же сети [network] и на той же ленте [fingerprint], а последний работавший в нём заметно медленнее
 * ([noticeablyFaster]) или не ответил. Иначе — обычный порядок. Протокол выбран вручную — [best] выбирает только среди
 * входов выбора, так что правило не уводит с выбранного протокола.
 */
fun startByFreshProbe(
    variants: List<Variant>,
    lastWorking: String?,
    record: FullProbeRecord?,
    now: Long,
    network: String?,
    fingerprint: String,
    params: AutoParams,
    avoid: Set<String> = emptySet(),
): FreshStart {
    val last = allowed(variants).firstOrNull { it.key == lastWorking }
        ?: return FreshStart(null, "no last working endpoint of the device choice: the full probe chooses")
    if (record == null) return FreshStart(null, "no full probe yet: starting with the last working ${last.key}")
    val ageMin = (now - record.atMillis) / 60_000
    if (network == null || record.network != network) {
        return FreshStart(null, "the last full probe ($ageMin min ago) was on another network: starting with the last working ${last.key}")
    }
    if (record.fingerprint != fingerprint) {
        return FreshStart(null, "the feed changed since the last full probe: starting with the last working ${last.key}")
    }
    if (now < record.atMillis || now - record.atMillis > params.freshProbeMillis) {
        return FreshStart(null, "the last full probe is $ageMin min old (fresh: ${params.freshProbeMillis / 60_000} min): " +
            "starting with the last working ${last.key}")
    }
    val b = best(variants, record.probes(), near = null, avoid = avoid)
        ?: return FreshStart(null, "no endpoint answered in the last full probe: starting with the last working ${last.key}")
    val bm = record.millis.getValue(b.key)
    if (b.key == last.key) return FreshStart(null, "the last working ${last.key} was the fastest ($bm ms, $ageMin min ago, same network)")
    // Полный замер — в пределах бюджета (BudgetedProbe): последний работавший мог в него не попасть. Не замерен — не
    // значит «не ответил»: обычный порядок, он пробуется первым.
    if (last.key !in record.millis && last.key !in record.failed) {
        return FreshStart(null, "the last working ${last.key} was not probed in the full probe $ageMin min ago (probe budget): " +
            "starting with it")
    }
    val lm = record.millis[last.key]
        ?: return FreshStart(b, "the last working ${last.key} did not answer in the full probe $ageMin min ago (same network): " +
            "starting with the fastest ${b.key} ($bm ms)")
    val rule = "needs ${params.fasterGainMillis} ms and ${params.fasterRatio}x faster"
    return if (noticeablyFaster(lm, bm, params)) {
        FreshStart(b, "the fastest ${b.key} ($bm ms) is noticeably faster than the last working ${last.key} ($lm ms) in the " +
            "full probe $ageMin min ago (same network, $rule): starting with it")
    } else {
        FreshStart(null, "the fastest ${b.key} ($bm ms) is not noticeably faster than the last working ${last.key} ($lm ms, " +
            "$rule): starting with the last working")
    }
}

/**
 * Итог полного замера в текущем подключении: [faster] — заметно более быстрый вариант, чем текущий [current] (null —
 * текущий лучший или разница не заметная); [why] — для журнала. Переход на него во время работы служба не делает:
 * selector sing-box с `interrupt_exist_connections: true` рвёт все открытые соединения приложений, то есть переход
 * заметен; вариант берётся при следующем подключении ([startByFreshProbe]).
 */
data class AfterFullProbe(val faster: Variant?, val why: String)

fun fasterAfterFullProbe(
    variants: List<Variant>,
    probes: Map<String, Probe>,
    current: String?,
    params: AutoParams,
    avoid: Set<String> = emptySet(),
): AfterFullProbe {
    val cur = probes[current]
    val cm = cur?.millis
    if (current == null || cur == null || !cur.ok || cm == null) {
        return AfterFullProbe(null, "the current endpoint has no answered probe: the regular checks decide")
    }
    val b = best(variants, probes, near = null, avoid = avoid) ?: return AfterFullProbe(null, "no endpoint of the device choice answered")
    if (b.key == current) return AfterFullProbe(null, "the current $current is the fastest ($cm ms): staying")
    val bm = probes.getValue(b.key).millis ?: return AfterFullProbe(null, "the fastest ${b.key} has no time")
    val rule = "${params.fasterGainMillis} ms and ${params.fasterRatio}x"
    return if (noticeablyFaster(cm, bm, params)) {
        AfterFullProbe(b, "${b.key} ($bm ms) is noticeably faster than the current $current ($cm ms, $rule): staying now — " +
            "a switch breaks the open connections (selector interrupt_exist_connections=true); the next connect starts " +
            "with it while this probe is fresh (${params.freshProbeMillis / 60_000} min, same network)")
    } else {
        AfterFullProbe(null, "the fastest ${b.key} ($bm ms) is not noticeably faster than the current $current ($cm ms, " +
            "needs $rule): staying")
    }
}

/**
 * Итог полного замера одной строкой для журнала: [top] самых быстрых ответивших из [keys] с временем (не под выбором
 * устройства — с пометкой `not chosen`: к ним «Авто» не подключается) и текущий [current].
 */
fun probeSummary(variants: List<Variant>, probes: Map<String, Probe>, keys: Collection<String>, current: String?, top: Int): String {
    val byKey = variants.associateBy { it.key }
    val answered = keys.mapNotNull { k -> probes[k]?.takeIf { it.ok }?.millis?.let { k to it } }.sortedBy { it.second }
    val fastest = answered.take(top).joinToString(", ") { (k, m) ->
        "$k $m ms${if (byKey[k]?.chosen == false) " (not chosen)" else ""}"
    }
    val cur = current?.let { k ->
        val p = probes[k]
        when {
            p == null -> "current $k not probed"
            p.ok -> "current $k ${p.millis} ms"
            else -> "current $k did not answer (${p.code})"
        }
    } ?: "no current endpoint"
    return "fastest: ${fastest.ifEmpty { "none answered" }}; $cur"
}

// ---------- Бюджет замеров (27.10.2026; docs/07, «Подбор «Авто»», «Бюджет замеров») ----------
//
// Полный замер всех входов (ноды × протоколы) растёт линейно с числом нод: при 40 нодах и 5 протоколах — 200 соединений
// на одно подключение одного клиента (батарея, трафик, минуты замера; сотни соединений к разным IP похожи для DPI на
// сканирование; при общем сбое все клиенты меряют всё разом). Поэтому число замеров на один полный замер ограничено
// [AutoParams.probeBudget] при любом числе нод.

/** Волна замеров: входы, которые меряются сейчас (до probeParallel одновременно), и строка для журнала (null — без неё). */
data class ProbeWave(val variants: List<Variant>, val note: String?)

/**
 * Один полный замер в пределах бюджета: служба берёт волну ([next]), меряет её целиком и снова спрашивает [next] с
 * итогами; null — замер окончен. Итог для журнала — [summary] (без адресов: ключи входов и имена нод).
 */
interface ProbeRun {
    /** Сколько кандидатов было (запускаемые входы выбранного места без исключённых). */
    val total: Int

    /** Предел замеров ([AutoParams.probeBudget]). */
    val budget: Int

    /** Замеренные входы этого замера в порядке замера. */
    val probed: List<String>

    fun next(probes: Map<String, Probe>): ProbeWave?

    /** Строка `full probe: …; skipped by budget: K` для журнала. */
    fun summary(probes: Map<String, Probe>): String

    /** Замеры только этого полного замера (не прежние итоги других входов): по ним — выбор лучшего. */
    fun results(probes: Map<String, Probe>): Map<String, Probe> = probed.mapNotNull { k -> probes[k]?.let { k to it } }.toMap()

    /** Пропущено по бюджету: кандидаты, которые этот замер не мерил. */
    fun skipped(): Int = total - probed.size
}

/** Ноды кандидатов в порядке ленты: нода [near] первой, затем ноды его места, затем остальные (порядок ленты). */
private fun nodesInOrder(candidates: List<Variant>, near: Variant?): List<List<Variant>> {
    val byNode = candidates.groupBy { it.node }.values.toList()
    if (near == null) return byNode
    return byNode.withIndex().sortedWith(
        compareBy<IndexedValue<List<Variant>>> { (_, n) -> if (n.first().node == near.node) 0 else if (n.first().samePlace(near)) 1 else 2 }
            .thenBy { it.index },
    ).map { it.value }
}

/**
 * Полный замер с бюджетом (подключение, подбор после отказа). Правило (docs/07, «Бюджет замеров»):
 *
 * - **уровень 1** — по одному входу у [AutoParams.probeLevel1Nodes] нод: нода [near] (текущий или отказавший вариант)
 *   и его место первыми, затем по порядку ленты (place_order сервера: при `nearest` — ближайшие). Вход ноды —
 *   протокол [lastProfile] (последним работавший в этой сети), нет его у ноды — первый вход ноды по порядку профилей
 *   ленты; только входы выбора устройства (к остальным подключаться нельзя; нода без них уровень 1 пропускает).
 *   [must] (текущий при подключении) меряется всегда — входом своей ноды, в счёт бюджета: «самый быстрый» сравнивает
 *   его с остальными в одних условиях;
 * - ни один вход порции не ответил — **следующая порция** нод того же размера (строка в журнале), и в ней — протокол,
 *   который в прошлых порциях ещё не пробовался (не ответивший у всех нод, вероятно, блокируется в этой сети);
 * - **уровень 2** — все остальные входы у [AutoParams.probeLevel2Nodes] лучших ответивших нод уровня 1 (порядок
 *   [best]: не отложенные проверками блокировок [avoid], рядом с [near], по времени, по порядку ленты);
 * - всего не больше [AutoParams.probeBudget] замеров; что не поместилось — «пропущено по бюджету» в [summary].
 */
class BudgetedProbe(
    candidates: List<Variant>,
    private val params: AutoParams,
    private val near: Variant? = null,
    private val lastProfile: String? = null,
    private val avoid: Set<String> = emptySet(),
    private val must: String? = null,
) : ProbeRun {
    private val order = candidates.withIndex().associate { (i, v) -> v.key to i }
    private val nodes = nodesInOrder(candidates, near)
    override val total: Int = candidates.size
    override val budget: Int = params.probeBudget
    override val probed = mutableListOf<String>()

    private var nextNode = 0
    private val level1 = mutableListOf<Variant>()
    private var portions = 0
    private var level2Nodes: List<String>? = null
    private val level2 = mutableListOf<Variant>()
    private var done = false
    private var stop: String? = null

    private fun left() = budget - probed.size

    /** Вход уровня 1 ноды: [must], иначе протокол [lastProfile], иначе первый ещё не пробованный протокол, иначе первый. */
    private fun pick(node: List<Variant>, tried: Set<String>): Variant? {
        node.firstOrNull { it.key == must }?.let { return it }
        val chosen = node.filter { it.chosen }
        if (chosen.isEmpty()) return null
        return chosen.firstOrNull { it.profile == lastProfile && it.profile !in tried }
            ?: chosen.firstOrNull { it.profile !in tried }
            ?: chosen.first()
    }

    private fun portion(tried: Set<String>): List<Variant> {
        val out = mutableListOf<Variant>()
        while (nextNode < nodes.size && out.size < minOf(params.probeLevel1Nodes, left())) {
            pick(nodes[nextNode++], tried)?.let { out += it }
        }
        return out
    }

    private fun take(wave: List<Variant>): List<Variant> = wave.also { w -> probed += w.map { it.key } }

    override fun next(probes: Map<String, Probe>): ProbeWave? {
        if (done) return null
        if (level2Nodes != null) {
            done = true
            return null
        }
        val answered = level1.filter { probes[it.key]?.ok == true }
        if (portions == 0 || answered.isEmpty()) {
            if (portions > 0 && (nextNode >= nodes.size || left() <= 0)) {
                done = true
                stop = if (left() <= 0) "budget spent, none answered" else "no more nodes, none answered"
                return null
            }
            // Протоколы, которые в прошлых порциях не ответили ни у одной ноды: в следующей — другой, где он есть.
            val tried = if (portions == 0) emptySet() else level1.map { it.profile }.toSet()
            val wave = portion(tried)
            if (wave.isEmpty()) {
                done = true
                stop = if (portions == 0) "no node of the choice to probe" else "no more nodes, none answered"
                return null
            }
            val note = if (portions == 0) {
                null
            } else {
                "full probe: none of the ${level1.size} level 1 node(s) answered: probing the next ${wave.size} node(s), " +
                    "a protocol not tried yet where the node has one (${left() - wave.size} of the budget $budget left after it)"
            }
            portions++
            level1 += take(wave)
            return ProbeWave(wave, note)
        }
        val ranked = answered.withIndex().sortedWith(
            compareBy<IndexedValue<Variant>> { (_, v) -> if (v.key in avoid) 1 else 0 }
                .thenBy { (_, v) -> if (near != null && v.samePlace(near)) 0 else 1 }
                .thenBy { (_, v) -> probes[v.key]?.millis ?: Long.MAX_VALUE }
                .thenBy { (_, v) -> order[v.key] ?: Int.MAX_VALUE },
        ).map { it.value.node }.distinct().take(params.probeLevel2Nodes)
        level2Nodes = ranked
        val rest = nodes.filter { it.first().node in ranked }
            .sortedBy { ranked.indexOf(it.first().node) }
            .flatten()
            .filter { it.key !in probed }
        val wave = rest.take(maxOf(0, left()))
        if (wave.isEmpty()) {
            done = true
            return null
        }
        level2 += take(wave)
        val cut = rest.size - wave.size
        return ProbeWave(wave, if (cut > 0) "full probe: level 2: $cut endpoint(s) of the best node(s) do not fit the budget $budget" else null)
    }

    override fun summary(probes: Map<String, Probe>): String {
        fun ok(l: List<Variant>) = l.count { probes[it.key]?.ok == true }
        val l1 = "level 1: ${level1.size} of ${nodes.size} node(s) in $portions portion(s), ${ok(level1)} answered" +
            (lastProfile?.let { " (protocol of the last working on this network: $it)" } ?: " (first protocol of each node)")
        val l2 = when {
            level2Nodes == null -> "level 2: none (${stop ?: "level 1 did not finish"})"
            level2.isEmpty() -> "level 2: ${level2Nodes!!.joinToString(", ")}: no other endpoint" +
                (if (left() <= 0) " in the budget" else "")
            else -> "level 2: ${level2Nodes!!.joinToString(", ")}: ${level2.size} endpoint(s), ${ok(level2)} answered"
        }
        return "full probe: $l1; $l2; skipped by budget: ${skipped()}"
    }
}

/**
 * Замер при открытии панели протоколов: по одному входу на протокол (панель показывает состояние протокола, а не
 * каждой ноды) — у текущей ноды [current], нет у неё протокола — у ноды того же места, затем первой по ленте; не больше
 * [AutoParams.probeBudget]. Так число замеров не зависит от числа нод.
 */
class PanelProbe(candidates: List<Variant>, current: Variant?, params: AutoParams) : ProbeRun {
    private val nodeName = current?.node
    private val wave: List<Variant> = nodesInOrder(candidates, current).flatten()
        .distinctBy { it.profile }
        .take(params.probeBudget)
    override val total: Int = candidates.size
    override val budget: Int = params.probeBudget
    override val probed = mutableListOf<String>()
    private var given = false

    override fun next(probes: Map<String, Probe>): ProbeWave? {
        if (given || wave.isEmpty()) return null
        given = true
        probed += wave.map { it.key }
        return ProbeWave(wave, null)
    }

    override fun summary(probes: Map<String, Probe>): String {
        val fromCurrent = wave.count { it.node == nodeName }
        return "full probe: panel: ${wave.size} protocol(s), one endpoint each (${fromCurrent} of the current node" +
            "${nodeName?.let { " $it" } ?: ""}), ${wave.count { probes[it.key]?.ok == true }} answered; skipped by budget: ${skipped()}"
    }
}

/**
 * Полный замер после отказа начинается со случайной задержки 0…[AutoParams.probeSpreadMaxMillis] (включительно), если
 * подбор начат не действием пользователя: при общем сбое (нода, провайдер) клиенты замечают отказ почти разом и иначе
 * мерили бы все ноды одновременно. Автоматические причины — [SwitchReason.CHECK_FAILED] (отказ проверок, в том числе
 * на новой сети) и [SwitchReason.FEED_CHANGED] (новая лента с панели, первый вход не ответил); смена выбора
 * ([SwitchReason.CHOICE_CHANGED]) и подключение — действие пользователя, без задержки.
 */
fun selectSpreadMillis(reason: SwitchReason, params: AutoParams, random: kotlin.random.Random): Long =
    if (selectIsAutomatic(reason) && params.probeSpreadMaxMillis > 0) random.nextLong(params.probeSpreadMaxMillis + 1) else 0L

fun selectIsAutomatic(reason: SwitchReason): Boolean = reason == SwitchReason.CHECK_FAILED || reason == SwitchReason.FEED_CHANGED

/**
 * Полный замер при подключении не нужен: есть свежий ([AutoParams.freshProbeMillis]) полный замер этой сети [network]
 * на этой ленте [fingerprint], и подключённый вариант [connected] (последний работавший или самый быстрый по нему) в
 * нём ответил. [reuse] — переиспользовать его итоги; [why] — для журнала (пишется всегда).
 */
data class FreshReuse(val reuse: Boolean, val why: String)

fun reuseFreshProbe(
    record: FullProbeRecord?,
    now: Long,
    network: String?,
    fingerprint: String,
    connected: String,
    params: AutoParams,
): FreshReuse {
    if (record == null) return FreshReuse(false, "no full probe yet")
    val ageMin = (now - record.atMillis) / 60_000
    return when {
        network == null || record.network != network -> FreshReuse(false, "the last full probe ($ageMin min ago) was on another network")
        record.fingerprint != fingerprint -> FreshReuse(false, "the feed changed since the last full probe")
        now < record.atMillis || now - record.atMillis > params.freshProbeMillis ->
            FreshReuse(false, "the last full probe is $ageMin min old (fresh: ${params.freshProbeMillis / 60_000} min)")
        connected !in record.millis -> FreshReuse(false, "$connected did not answer or was not probed in the full probe $ageMin min ago")
        else -> FreshReuse(true, "the full probe $ageMin min ago on this network (${record.millis.size + record.failed.size} " +
            "endpoint(s)) has $connected answered (${record.millis.getValue(connected)} ms): reusing it, no new full probe")
    }
}

/**
 * Протокол, последним работавший в сети (номер сети Android, как у [FullProbeRecord]): им уровень 1 бюджета
 * ([BudgetedProbe]) меряет ноды. Без адресов: только профиль.
 */
data class NetworkProfile(val network: String, val profile: String, val atMillis: Long) {
    fun toJson(): JSONObject = JSONObject().put("network", network).put("profile", profile).put("at", atMillis)

    companion object {
        /** Не та форма — [JSONException]. */
        fun fromJson(o: JSONObject) = NetworkProfile(o.getString("network"), o.getString("profile"), o.getLong("at"))
    }
}

/**
 * Последний работавший протокол сети в файле службы (`noBackupFilesDir/vpn/network_profile.json`, docs/03):
 * переживает перезапуск процесса :vpn. Одна запись — номер сети меняется при её переподключении, прежние не нужны.
 * Не читается или испорчен — записи нет (строка `warn`: уровень 1 меряет первый протокол ноды), не записать — `error`,
 * запись остаётся в памяти. Не потокобезопасен: служба зовёт его с главного потока.
 */
class NetworkProfileStore(private val file: TextFile, private val log: LogSink) {
    private var loaded = false
    private var last: NetworkProfile? = null

    /** Протокол, последним работавший в сети [network]; другой сети или записи нет — null. */
    fun profileFor(network: String?): String? {
        if (!loaded) {
            loaded = true
            last = try {
                file.read()?.let { NetworkProfile.fromJson(JSONObject(it)) }
            } catch (e: IOException) {
                log("warn", "last working protocol of the network is not readable (${e.javaClass.simpleName}): level 1 probes the first protocol of each node")
                null
            } catch (e: JSONException) {
                log("warn", "last working protocol of the network is damaged: level 1 probes the first protocol of each node")
                null
            }
        }
        return last?.takeIf { network != null && it.network == network }?.profile
    }

    fun save(p: NetworkProfile) {
        if (loaded && last?.network == p.network && last?.profile == p.profile) return
        loaded = true
        last = p
        try {
            file.write(p.toJson().toString())
        } catch (e: IOException) {
            log("error", "last working protocol of the network is not saved (${e.javaClass.simpleName}): it is used until the service restarts")
        }
    }
}

/**
 * Решение после неудачной проверки текущего варианта: [failsInRow] — уже с этой. Порог не достигнут — проверка
 * повторится ([Retry]); достигнут — протокол выбран — [Fail] без переключения; иначе — [Select] (полный замер и подбор).
 */
sealed interface CheckDecision {
    data class Retry(val failsInRow: Int) : CheckDecision
    data object Select : CheckDecision
    data class Fail(val failure: SelectFailure) : CheckDecision

    /** Протокол туннеля закреплён, но новейшая лента службы — с «Авто» ([newerFeedIsAuto]): подбор по ней, не отказ. */
    data object ApplyNewerFeed : CheckDecision
}

/** [latest] — выбор новейшей ленты службы (может ждать «подключено», ещё не применена); null — новее нет. */
fun afterFailedCheck(failsInRow: Int, params: AutoParams, choice: DeviceChoice, latest: DeviceChoice? = null): CheckDecision = when {
    failsInRow < params.failsBeforeSwitch -> CheckDecision.Retry(failsInRow)
    newerFeedIsAuto(choice, latest) -> CheckDecision.ApplyNewerFeed
    !choice.protocolAuto -> CheckDecision.Fail(SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL))
    else -> CheckDecision.Select
}

/**
 * Отказ «выбранный протокол не отвечает» допустим, только если протокол закреплён и в новейшей ленте службы: настройку
 * сменили на «Авто», пока туннель работал на старой ленте, — это уже «Авто» (полевой случай 26.10.2026, docs/07).
 */
fun newerFeedIsAuto(running: DeviceChoice, latest: DeviceChoice?): Boolean =
    !running.protocolAuto && latest != null && latest.protocolAuto

/**
 * Защита от частых переключений и возврат на основной (Ф2-5). Состояние одного подключения; время — от вызывающего
 * (в тестах — своё). Не потокобезопасен: служба зовёт его с главного потока.
 *
 * - [failed]/[passed] — счёт неудачных проверок подряд (порог — [AutoParams.failsBeforeSwitch]);
 * - [switchedAway] — переход с основного на запасной: с этого момента считается пауза до проверки основного;
 * - [returnDue] — пора проверить основной; [returned] — вернулись на основной;
 * - основной отказал раньше, чем через паузу после возврата, — пауза удваивается до [AutoParams.returnPauseMaxMillis]
 *   (основной «мигает»: не возвращаемся на него каждые несколько минут). Ровная работа основного дольше паузы —
 *   пауза снова исходная.
 */
class SwitchGuard(private val params: AutoParams) {
    var failsInRow = 0
        private set

    /** Основной вариант: выбранный при подключении, пользователем («Вернуть») или после смены выбора. */
    var primary: String? = null
        private set

    /** Текущая пауза до возврата на основной. */
    var returnPauseMillis = params.returnPauseMillis
        private set

    private var awaySince: Long? = null
    private var lastReturnCheck: Long? = null
    private var returnedAt: Long? = null

    val away: Boolean get() = awaySince != null

    /** Подключились к [key] (подключение, выбор пользователя, смена выбора): он — основной, счёт и пауза — сначала. */
    fun reset(key: String) {
        primary = key
        failsInRow = 0
        awaySince = null
        lastReturnCheck = null
        returnedAt = null
        returnPauseMillis = params.returnPauseMillis
    }

    /** Неудачная проверка текущего; ответ — сколько подряд. */
    fun failed(): Int = ++failsInRow

    fun passed() {
        failsInRow = 0
    }

    /**
     * Переход с текущего на запасной в [now] (подбор после отказа). Отказал основной вскоре после возврата на него —
     * пауза удваивается; иначе — исходная.
     */
    fun switchedAway(fromPrimary: Boolean, now: Long) {
        failsInRow = 0
        if (fromPrimary) {
            val back = returnedAt
            returnPauseMillis = if (back != null && now - back < returnPauseMillis) {
                minOf(returnPauseMillis * 2, params.returnPauseMaxMillis)
            } else {
                params.returnPauseMillis
            }
            awaySince = now
            lastReturnCheck = null
        } else if (awaySince == null) {
            awaySince = now
        }
    }

    /** Пора проверить основной: ушли с него и с ухода (или прошлой проверки основного) прошла пауза. */
    fun returnDue(now: Long): Boolean {
        val since = lastReturnCheck ?: awaySince ?: return false
        return now - since >= returnPauseMillis
    }

    /** Основной проверен в [now] и не ответил: следующая проверка — через паузу. */
    fun returnCheckFailed(now: Long) {
        lastReturnCheck = now
    }

    /** Вернулись на основной в [now]. */
    fun returned(now: Long) {
        awaySince = null
        lastReturnCheck = null
        returnedAt = now
        failsInRow = 0
    }
}
