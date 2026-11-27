package com.tayravpn.app.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.util.UUID

// Проверки блокировки входа (план #91, Ф2-3; VPN-system docs/19, «Определение блокировки по имени (SNI)»). Сами
// проверки 1–6 и вывод делает ядро (Tunnel.blockCheck, core/blockcheck) мимо туннеля; здесь — чистый Kotlin без
// Android: параметры, частота, итог ядра, выводы для «Авто» и отчёты, ждущие интерфейс. Проверяет BlockChecksTest.
//
// Правила (docs/07-configuration.md, «Проверки блокировок»):
//   - когда: вариант не ответил — при подключении (последний работавший), в фоновой проверке (порог отказов) и в
//     подборе «Авто» (не ответившие в полном замере); параллельно с подбором, переключение их не ждёт;
//   - частота: один набор на вход за [BlockCheckParams.perEntryIntervalMillis], не больше [BlockCheckParams.maxPerEvent]
//     входов за один отказ и [BlockCheckParams.maxQueued] в очереди;
//   - вывод живёт [BlockCheckParams.verdictTtlMillis] и только на той сети, где получен (смена сети — выводы сначала);
//   - «Авто» откладывает входы, которых касается вывод (affected ядра): «IP или порт» и «замедление» — тот же адрес и
//     транспорт (другая нода или вход другого адреса, например через CDN, идут раньше), «одно имя», «метка ноды»,
//     «зона по SNI» — то же имя, метка или зона (раньше идёт другой профиль); отложенный вход не исключён: если других
//     нет, подключаемся к нему; «протокол узнан и оборван» — тот же профиль на любой ноде (раньше идёт другой профиль);
//   - что видит пользователь ([BlockNotices]): не больше одного итога на отказ; «не определено» — только если отказ
//     кончился отказом подключения; «IP или порт» — только если повторился (см. [BlockCheckParams.ipPortRepeatMinMillis]).
//     Журнал службы и отчёт панели получают каждый итог.

/**
 * Параметры проверок — явные значения (docs/07, «Проверки блокировок»); служба пишет их в журнал при запуске
 * ([describe]), ядру уходят [coreOptions].
 */
data class BlockCheckParams(
    /** Срок одной проверки 1–5 (TCP, рукопожатие TLS или QUIC). */
    val timeoutMillis: Long,
    /** Нейтральный адрес «IP:порт»: туда идёт «то же имя — на чужой адрес». */
    val neutralAddress: String,
    /** Контрольное имя нейтрального адреса (его действующий сертификат). */
    val neutralName: String,
    /** Адрес проверки 6: тело не меньше [transferBytes] через сам вход. */
    val transferUrl: String,
    val transferBytes: Long,
    /** Данных нет столько после начала ответа — «заморозка». */
    val stallMillis: Long,
    /** Срок проверки 6 целиком. */
    val transferTimeoutMillis: Long,
    /** Не чаще одного набора на вход за это время (VPN-system docs/19: «не чаще одного набора на вход за интервал»). */
    val perEntryIntervalMillis: Long,
    /** Сколько входов проверяется за один отказ (полный замер может не ответить у десятка). */
    val maxPerEvent: Int,
    /** Сколько наборов ждёт в очереди (идёт один за раз); больше — новые пропускаются со строкой в журнале. */
    val maxQueued: Int,
    /** Сколько живёт вывод для «Авто». */
    val verdictTtlMillis: Long,
    /** Сколько итогов ждёт отправки интерфейсом (очередь отчётов — в интерфейсе, block_report_queue.dart). */
    val maxPendingReports: Int,
    /**
     * «IP или порт» показывается, только если тот же вход (или вход, которого касался прошлый вывод) на сети того же
     * типа получил его снова не раньше чем через это время после первого ([BlockNotices]): один сбой мобильной сети на
     * несколько минут — не блокировка адреса (полевой отчёт 12.11.2026).
     */
    val ipPortRepeatMinMillis: Long,
    /** …и не позже этого: первый вывод старше — забыт, новый снова считается первым. */
    val ipPortRepeatMaxMillis: Long,
) {
    init {
        require(ipPortRepeatMinMillis in 0 until ipPortRepeatMaxMillis) { "ip_port repeat window" }
        require(timeoutMillis in 100..60_000) { "timeoutMillis" }
        require(transferTimeoutMillis in 100..120_000 && stallMillis in 50 until transferTimeoutMillis) { "transfer timing" }
        require(perEntryIntervalMillis > 0 && verdictTtlMillis > 0) { "intervals must be positive" }
        require(maxPerEvent >= 1 && maxQueued >= 1 && maxPendingReports >= 1) { "limits must be at least 1" }
    }

    fun coreOptions(): String = JSONObject()
        .put("timeout_ms", timeoutMillis)
        .put("neutral_address", neutralAddress)
        .put("neutral_name", neutralName)
        .put("transfer_url", transferUrl)
        .put("transfer_bytes", transferBytes)
        .put("stall_ms", stallMillis)
        .put("transfer_timeout_ms", transferTimeoutMillis)
        .toString()

    /** Строка запуска службы: адреса проверки — свои (не ноды), их видно. */
    fun describe(): String =
        "block_check_timeout_ms=$timeoutMillis block_check_neutral=$neutralAddress block_check_neutral_name=$neutralName " +
            "block_check_transfer_url=$transferUrl block_check_transfer_bytes=$transferBytes " +
            "block_check_stall_ms=$stallMillis block_check_transfer_timeout_ms=$transferTimeoutMillis " +
            "block_check_interval_s=${perEntryIntervalMillis / 1000} block_check_max_per_event=$maxPerEvent " +
            "block_check_max_queued=$maxQueued block_verdict_ttl_s=${verdictTtlMillis / 1000} " +
            "block_reports_pending_max=$maxPendingReports block_ip_port_repeat_min_s=${ipPortRepeatMinMillis / 1000} " +
            "block_ip_port_repeat_max_s=${ipPortRepeatMaxMillis / 1000}"

    companion object {
        /**
         * По умолчанию (docs/07): 5 с на проверку (рукопожатие с нодой в другой стране — сотни мс, запас на мобильную
         * сеть); нейтральный адрес — 1.1.1.1:443 с именем one.one.one.one (Cloudflare: тот же резолвер, что DNS в
         * туннеле, решение Д8; зоны имён нод и так в Cloudflare — нового имени третьей стороне не уходит); проверка 6 —
         * 256 КиБ с speed.cloudflare.com (отдаёт ровно столько байт, сколько попросили), «заморозка» — 4 с без данных,
         * срок — 15 с; один набор на вход за 30 мин, 3 входа за отказ, 3 в очереди; вывод живёт 30 мин; 20 итогов ждут
         * интерфейс; «IP или порт» показывается, если повторился через 10 мин – 2 ч (короткий сбой сети проходит
         * быстрее, а повтор того же входа на той же сети раньше чем через 30 мин бывает только после смены сети).
         */
        val DEFAULT = BlockCheckParams(
            timeoutMillis = 5_000,
            neutralAddress = "1.1.1.1:443",
            neutralName = "one.one.one.one",
            transferUrl = "https://speed.cloudflare.com/__down?bytes=262144",
            transferBytes = 262_144,
            stallMillis = 4_000,
            transferTimeoutMillis = 15_000,
            perEntryIntervalMillis = 1_800_000,
            maxPerEvent = 3,
            maxQueued = 3,
            verdictTtlMillis = 1_800_000,
            maxPendingReports = 20,
            ipPortRepeatMinMillis = 600_000,
            ipPortRepeatMaxMillis = 7_200_000,
        )
    }
}

/** Выводы ядра (BlockReport.verdict) и коды записи журнала переключений (docs/05-errors.md, «Проверки блокировок»). */
object BlockVerdict {
    const val IP_PORT = "ip_port"
    const val ONE_NAME = "one_name"
    const val NODE_LABEL = "node_label"
    const val SNI_ZONE = "sni_zone"
    const val THROTTLING = "throttling"

    /** TCP и рукопожатие TLS проходят, передачу через вход обрывают: DPI узнал протокол (core/blockcheck). */
    const val PROTOCOL_RESET = "protocol_reset"
    const val UNDETERMINED = "undetermined"

    val ALL = setOf(IP_PORT, ONE_NAME, NODE_LABEL, SNI_ZONE, THROTTLING, PROTOCOL_RESET, UNDETERMINED)

    /** Код записи журнала переключений и текста интерфейса: `block_<вывод>`. */
    fun code(verdict: String): String = "block_$verdict"
}

/** Одна проверка ядра (CheckResult отчёта; detail — только в журнал службы). */
data class BlockCheckItem(val check: Int, val result: String, val bytes: Long?, val ms: Long?, val detail: String) {
    fun toJson(): JSONObject = JSONObject().put("check", check).put("result", result).also { o ->
        bytes?.let { o.put("bytes", it) }
        ms?.let { o.put("ms", it) }
    }

    companion object {
        val RESULTS = setOf("ok", "tls_error", "reset", "timeout", "frozen", "skipped")

        fun fromJson(o: JSONObject): BlockCheckItem {
            val r = o.getString("result")
            if (r !in RESULTS) throw JSONException("check result $r")
            return BlockCheckItem(
                check = o.getInt("check"),
                result = r,
                bytes = if (o.has("bytes")) o.getLong("bytes") else null,
                ms = if (o.has("ms")) o.getLong("ms") else null,
                detail = o.optString("detail", ""),
            )
        }
    }
}

/** Итог ядра (tunnel.BlockCheckResult): без адресов, имён и ключей. */
data class BlockCheckResult(
    val key: String,
    val cls: String,
    val checks: List<BlockCheckItem>,
    val verdict: String,
    val neutral: String,
    val dns: String,
    val affected: List<String>,
    val millis: Long,
) {
    /** Строка журнала службы. */
    fun line(): String =
        "block check $key: verdict=$verdict class=$cls neutral=$neutral dns=$dns millis=$millis affected=${affected.size} checks=" +
            checks.joinToString(",") { c -> "${c.check}:${c.result}" + (if (c.detail.isNotEmpty()) "(${c.detail})" else "") }

    companion object {
        /** JSON ядра; не та форма (не шесть проверок, незнакомый вывод) — [JSONException]. */
        fun parse(json: String): BlockCheckResult {
            val o = JSONObject(json)
            val a = o.getJSONArray("checks")
            val checks = List(a.length()) { BlockCheckItem.fromJson(a.getJSONObject(it)) }
            if (checks.map { it.check } != listOf(1, 2, 3, 4, 5, 6)) throw JSONException("checks must be 1..6")
            val verdict = o.getString("verdict")
            if (verdict !in BlockVerdict.ALL) throw JSONException("verdict $verdict")
            val aff = o.getJSONArray("affected")
            return BlockCheckResult(
                key = o.getString("key"),
                cls = o.getString("class"),
                checks = checks,
                verdict = verdict,
                neutral = o.getString("neutral"),
                dns = o.getString("dns"),
                affected = List(aff.length()) { aff.getString(it) },
                millis = o.getLong("millis"),
            )
        }
    }
}

/**
 * Частота проверок (не потокобезопасна: главный поток службы). [admit] — какие из [keys] проверить сейчас: не чаще
 * одного набора на вход за интервал, не больше maxPerEvent за раз и maxQueued в очереди; [done] — набор кончился.
 * Пропуски — строкой в журнал (вызывающий пишет [Admission.skipped]).
 */
class BlockCheckLimiter(private val params: BlockCheckParams) {
    private val lastAt = mutableMapOf<String, Long>()
    private val queued = mutableSetOf<String>()

    data class Admission(val run: List<String>, val skipped: Map<String, String>)

    fun admit(keys: List<String>, now: Long): Admission {
        val run = mutableListOf<String>()
        val skipped = linkedMapOf<String, String>()
        for (k in keys.distinct()) {
            val last = lastAt[k]
            when {
                k in queued -> skipped[k] = "already queued"
                last != null && now - last < params.perEntryIntervalMillis ->
                    skipped[k] = "checked ${(now - last) / 1000} s ago (interval ${params.perEntryIntervalMillis / 1000} s)"
                run.size >= params.maxPerEvent -> skipped[k] = "max ${params.maxPerEvent} per failure"
                queued.size >= params.maxQueued -> skipped[k] = "queue full (${params.maxQueued})"
                else -> {
                    run += k
                    queued += k
                    lastAt[k] = now
                }
            }
        }
        return Admission(run, skipped)
    }

    fun done(key: String) {
        queued.remove(key)
    }

    /** Сеть сменилась: блокировка — свойство сети, проверять можно снова. */
    fun networkChanged() {
        lastAt.clear()
    }
}

/** Выводы для «Авто»: свежие (verdictTtlMillis) и только той сети, где получены ([networkChanged] — сначала). */
class BlockVerdicts(private val params: BlockCheckParams) {
    private data class Entry(val result: BlockCheckResult, val at: Long)

    private val byKey = mutableMapOf<String, Entry>()

    fun add(r: BlockCheckResult, now: Long) {
        byKey[r.key] = Entry(r, now)
    }

    fun networkChanged() = byKey.clear()

    /** Последний свежий вывод о [key]; null — нет. */
    fun of(key: String, now: Long): BlockCheckResult? = byKey[key]?.takeIf { now - it.at < params.verdictTtlMillis }?.result

    /**
     * Входы, которые «Авто» откладывает: affected свежих выводов, кроме «не определено» (причина не найдена — откладывать
     * нечего, кроме самого входа, а он и так не ответил).
     */
    fun avoid(now: Long): Set<String> = byKey.values
        .filter { now - it.at < params.verdictTtlMillis && it.result.verdict != BlockVerdict.UNDETERMINED }
        .flatMap { it.result.affected }
        .toSet()
}

/** Где подключение, когда пришёл итог проверок: от этого зависит, показывать ли «не определено». */
enum class BlockShowState {
    /** Подключено (в том числе идёт проверка): через другой вход всё работает. */
    CONNECTED,

    /** Подключение, замер, подбор, переподключение: чем кончится отказ, ещё не известно. */
    BUSY,

    /** Отказ подключения: пользователю нужно объяснение. */
    FAILED,

    /** VPN выключен или выключается. */
    OFF,
    ;

    companion object {
        fun of(s: VpnState): BlockShowState = when (s) {
            is VpnState.Connected, is VpnState.Checking -> CONNECTED
            VpnState.Connecting, VpnState.Probing, VpnState.Selecting, VpnState.Reconnecting -> BUSY
            is VpnState.Failed -> FAILED
            VpnState.Disconnected, VpnState.Disconnecting -> OFF
        }
    }
}

/** Решение [BlockNotices] об итоге проверок. */
sealed interface BlockShow {
    /** Показать: запись журнала переключений и текст под ошибкой на главном экране. */
    data object Show : BlockShow

    /** Отложить до конца отказа: показать, если он кончится отказом подключения ([BlockNotices.claim]). */
    data class Hold(val why: String) : BlockShow

    /** Не показывать; [why] — в журнал службы. */
    data class Hide(val why: String) : BlockShow
}

/**
 * Что из итогов проверок видит пользователь (docs/07, «Проверки блокировок: что видно пользователю»). Журнал службы,
 * выводы для «Авто» и отчёт панели получают каждый итог; правило решает только запись журнала переключений и текст
 * на главном экране. Полевые отчёты 11–12.11.2026: после удачного переключения подряд шли три «Не удалось понять…»
 * о других входах подбора, а «Похоже, провайдер блокирует адрес сервера» — после одного десятиминутного сбоя сети.
 *
 * Правила по порядку:
 *  1. «IP или порт» в первый раз (для входа и сети этого типа) не показывается: показывается повтор не раньше
 *     [BlockCheckParams.ipPortRepeatMinMillis] и не позже [BlockCheckParams.ipPortRepeatMaxMillis] после первого;
 *  2. один отказ ([episode]: отказ при подключении или в проверке вместе с подбором после него) — не больше одного
 *     показанного итога;
 *  3. «не определено»: подключено — не показывается (делать пользователю нечего); подключение ещё решается —
 *     откладывается до конца отказа (показывается, только если он кончился отказом); VPN выключен — не показывается;
 *  4. остальное показывается.
 *
 * Не потокобезопасен: главный поток службы.
 */
class BlockNotices(private val params: BlockCheckParams) {
    private data class IpPort(val firstAt: Long)

    /** Первый не показанный «IP или порт» по «вход|тип сети» (и по входам, которых он касался). */
    private val ipPortFirst = mutableMapOf<String, IpPort>()

    /** Отказы, по которым итог уже показан (последние [EPISODES_KEPT]). */
    private val shownEpisodes = ArrayDeque<Long>()

    fun decide(r: BlockCheckResult, episode: Long, state: BlockShowState, networkType: String, now: Long): BlockShow {
        if (r.verdict == BlockVerdict.IP_PORT) {
            ipPortFirst.entries.removeAll { now - it.value.firstAt > params.ipPortRepeatMaxMillis }
            val keys = (listOf(r.key) + r.affected).distinct().map { "$it|$networkType" }
            val first = keys.mapNotNull { ipPortFirst[it] }.minByOrNull { it.firstAt }
            when {
                first == null -> {
                    for (k in keys) ipPortFirst[k] = IpPort(now)
                    return BlockShow.Hide(
                        "first ip_port on $networkType: shown if it repeats in ${params.ipPortRepeatMinMillis / 60_000}-" +
                            "${params.ipPortRepeatMaxMillis / 60_000} min (block_ip_port_repeat_min_s)",
                    )
                }
                now - first.firstAt < params.ipPortRepeatMinMillis ->
                    return BlockShow.Hide("ip_port repeated after ${(now - first.firstAt) / 1000} s only: not yet shown")
            }
        }
        if (episode in shownEpisodes) return BlockShow.Hide("one message per failure: this failure already has one")
        if (r.verdict == BlockVerdict.UNDETERMINED) {
            when (state) {
                BlockShowState.CONNECTED -> return BlockShow.Hide("connected: the cause is not found and there is nothing to do")
                BlockShowState.OFF -> return BlockShow.Hide("the vpn is off")
                BlockShowState.BUSY -> return BlockShow.Hold("the failure is not over: shown only if the vpn fails")
                BlockShowState.FAILED -> Unit
            }
        }
        claim(episode)
        return BlockShow.Show
    }

    /** Показать итог отказа [episode], если по нему ещё ничего не показано: true — показать (отказ теперь занят). */
    fun claim(episode: Long): Boolean {
        if (episode in shownEpisodes) return false
        shownEpisodes.addLast(episode)
        while (shownEpisodes.size > EPISODES_KEPT) shownEpisodes.removeFirst()
        return true
    }

    companion object {
        /** Сколько последних отказов помнить: итоги идут по одному за раз, старше пары отказов их не бывает. */
        const val EPISODES_KEPT = 16
    }
}

/** Тип сети отчёта (BlockReport.network_type) по типу сети службы (Underlying: wifi, cellular, ethernet, other). */
fun reportNetworkType(kind: String?): String = when (kind) {
    "wifi" -> "wifi"
    "cellular" -> "mobile"
    "ethernet" -> "ethernet"
    else -> "other"
}

/**
 * Итог, ждущий интерфейса: всё для отчёта панели (BlockReport), кроме server_name (его интерфейс берёт из своей ленты
 * по ноде и входу — параметры серверов процесс :vpn интерфейсу не передаёт), номера устройства и версии приложения.
 */
data class PendingBlockReport(
    val reportId: String,
    val checkedAtMillis: Long,
    val networkType: String,
    val node: String,
    val endpointId: String,
    val profile: String,
    val checks: List<BlockCheckItem>,
    val verdict: String,
    /** Профиль варианта, через который подключено в момент итога; "" — ни через какой. */
    val fallback: String,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("report_id", reportId)
        .put("checked_at", checkedAtMillis)
        .put("network_type", networkType)
        .put("node", node)
        .put("endpoint_id", endpointId)
        .put("profile", profile)
        .put("checks", JSONArray(checks.map { it.toJson() }))
        .put("verdict", verdict)
        .put("fallback", fallback)

    companion object {
        fun of(r: BlockCheckResult, v: Variant, at: Long, networkType: String, fallback: String, id: String = UUID.randomUUID().toString()) =
            PendingBlockReport(id, at, networkType, v.node, v.key.substringAfter('/'), v.profile, r.checks, r.verdict, fallback)

        fun fromJson(o: JSONObject): PendingBlockReport {
            val a = o.getJSONArray("checks")
            return PendingBlockReport(
                reportId = o.getString("report_id"),
                checkedAtMillis = o.getLong("checked_at"),
                networkType = o.getString("network_type"),
                node = o.getString("node"),
                endpointId = o.getString("endpoint_id"),
                profile = o.getString("profile"),
                checks = List(a.length()) { BlockCheckItem.fromJson(a.getJSONObject(it)) },
                verdict = o.getString("verdict"),
                fallback = o.getString("fallback"),
            )
        }
    }
}

/**
 * Итоги, ждущие интерфейса (`noBackupFilesDir/vpn/block_reports.json`): интерфейс забирает их (MSG_BLOCK_REPORTS), ставит
 * в свою очередь отчётов и подтверждает ([ack]) — только тогда они удаляются. Не больше [max]: новый вытесняет самый
 * старый строкой в журнале. Файл испорчен — начинается заново (строка `error`). Не потокобезопасен: главный поток.
 */
class PendingBlockReports(private val file: TextFile, private val log: LogSink, private val max: Int) {
    private val items = ArrayDeque<PendingBlockReport>()

    init {
        require(max >= 1) { "max must be at least 1" }
        load()
    }

    fun list(): List<PendingBlockReport> = items.toList()

    fun add(r: PendingBlockReport) {
        items.addLast(r)
        while (items.size > max) {
            val old = items.removeFirst()
            log("warn", "block reports waiting for the interface: ${old.reportId} dropped (max $max)")
        }
        save()
    }

    /** Интерфейс поставил итоги в свою очередь: удалить их. */
    fun ack(ids: Collection<String>) {
        val before = items.size
        items.removeAll { it.reportId in ids }
        if (items.size != before) save()
        log("info", "block reports handed to the interface: ${before - items.size}, ${items.size} still waiting")
    }

    private fun save() {
        try {
            file.write(JSONArray(items.map { it.toJson() }).toString())
        } catch (e: IOException) {
            log("error", "block reports waiting for the interface are not saved (${e.javaClass.simpleName}): they stay until the service restarts")
        }
    }

    private fun load() {
        val text = try {
            file.read()
        } catch (e: IOException) {
            log("error", "block reports waiting for the interface are not readable (${e.javaClass.simpleName}): starting anew")
            return
        } ?: return
        try {
            val a = JSONArray(text)
            for (i in 0 until a.length()) items.addLast(PendingBlockReport.fromJson(a.getJSONObject(i)))
        } catch (e: JSONException) {
            log("error", "block reports waiting for the interface are damaged: starting anew")
            items.clear()
        }
    }
}

/**
 * Какие варианты проверять после полного замера: не ответившие разрешённые (выбор устройства), первым — [first]
 * (текущий или последний работавший, если он среди них); порядок — как в ленте.
 */
fun blockCheckCandidates(variants: List<Variant>, probes: Map<String, Probe>, first: String?): List<String> {
    val failed = allowed(variants).filter { probes[it.key]?.ok == false }.map { it.key }
    return if (first != null && first in failed) listOf(first) + (failed - first) else failed
}
