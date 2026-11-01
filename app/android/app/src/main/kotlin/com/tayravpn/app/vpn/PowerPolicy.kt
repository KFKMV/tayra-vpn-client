package com.tayravpn.app.vpn

import org.json.JSONException
import org.json.JSONObject

/**
 * Фоновая работа службы и сон телефона (Doze, план #91 Ф1-1; docs/07-configuration.md, «Doze и батарея»). Здесь —
 * только правила (проверяются unit-тестами на JVM); таймеры, будильник и WakeLock — в [TayraVpnService].
 *
 * Как устроено:
 * - таймеры проверок «Авто» и обновления ленты — Handler главного потока: они идут по времени бодрствования
 *   процессора (uptime) и телефон не будят — пока он спит, они стоят;
 * - экран выключен — проверка текущего варианта не чаще [PowerParams.asleepCheckIntervalMillis] (трафик замеров не
 *   будит радиомодуль каждую минуту);
 * - экран включился или Doze кончился — просроченное по часам с учётом сна (elapsedRealtime) делается сразу:
 *   проверка текущего варианта и запрос ленты ([overdue]);
 * - настройка «Проверять подключение во сне» ([ServiceSettings.checksWhileAsleep]) — будильник AlarmManager
 *   (setAndAllowWhileIdle, ELAPSED_REALTIME_WAKEUP) раз в [PowerParams.wakeCheckIntervalMillis] и WakeLock не дольше
 *   [PowerParams.wakeLockMillis] на одну проверку. Постоянного WakeLock нет.
 */
enum class PowerState {
    /** Экран включён. */
    AWAKE,

    /** Экран выключен, Doze ещё нет. */
    SCREEN_OFF,

    /** Doze (PowerManager.isDeviceIdleMode). */
    IDLE;

    fun code(): String = name.lowercase()
}

/** Состояние телефона по PowerManager: Doze важнее выключенного экрана. */
fun powerStateOf(interactive: Boolean, deviceIdle: Boolean): PowerState = when {
    deviceIdle -> PowerState.IDLE
    !interactive -> PowerState.SCREEN_OFF
    else -> PowerState.AWAKE
}

data class PowerParams(
    /** Экран выключен: проверка текущего варианта не чаще (таймер по бодрствованию — телефон не будит). */
    val asleepCheckIntervalMillis: Long,
    /** «Проверять подключение во сне»: будильник, который будит телефон. Android сам не даёт чаще раза в ~9 мин. */
    val wakeCheckIntervalMillis: Long,
    /** Предел WakeLock на одну проверку по будильнику (замер — до PROBE_TIMEOUT_MS, лента — до тайм-аута API). */
    val wakeLockMillis: Long,
) {
    init {
        require(asleepCheckIntervalMillis > 0) { "asleepCheckIntervalMillis must be positive" }
        require(wakeCheckIntervalMillis >= MIN_WAKE_INTERVAL_MILLIS) {
            "wakeCheckIntervalMillis must be at least ${MIN_WAKE_INTERVAL_MILLIS / 60_000} min (Android limits while-idle alarms)"
        }
        require(wakeLockMillis in 1..120_000) { "wakeLockMillis must be within 1..120000" }
    }

    fun describe(): String =
        "asleep_check_interval_s=${asleepCheckIntervalMillis / 1000} wake_check_interval_s=${wakeCheckIntervalMillis / 1000} " +
            "wake_lock_max_s=${wakeLockMillis / 1000}"

    companion object {
        /** Android откладывает будильники «и во сне» одного приложения не чаще, чем раз в 9 мин (Doze). */
        const val MIN_WAKE_INTERVAL_MILLIS = 540_000L

        /**
         * По умолчанию (docs/07): экран выключен — проверка раз в 5 мин времени бодрствования; во сне (если включено) —
         * будильник раз в 15 мин; WakeLock — до 30 с на проверку.
         */
        val DEFAULT = PowerParams(asleepCheckIntervalMillis = 300_000, wakeCheckIntervalMillis = 900_000, wakeLockMillis = 30_000)
    }
}

/** Пауза до следующей обычной проверки текущего варианта. */
fun checkDelay(power: PowerState, auto: AutoParams, p: PowerParams): Long =
    if (power == PowerState.AWAKE) auto.checkIntervalMillis else maxOf(auto.checkIntervalMillis, p.asleepCheckIntervalMillis)

/**
 * Будильник проверки во сне: через сколько; null — не нужен (настройка выключена, экран включён или VPN не
 * подключён — тогда будильник снимается).
 */
fun wakeAlarmDelay(power: PowerState, checksWhileAsleep: Boolean, connected: Boolean, p: PowerParams): Long? =
    if (connected && checksWhileAsleep && power != PowerState.AWAKE) p.wakeCheckIntervalMillis else null

/** Что просрочено по часам с учётом сна. */
data class Overdue(val check: Boolean, val feed: Boolean)

/**
 * Просрочено ли к [now] (elapsedRealtime): проверка — последняя была раньше [checkIntervalMillis] назад (или не было
 * ни одной); лента — запроса не было дольше [feedIntervalMillis] (null — ленту не опрашиваем: не подключено).
 */
fun overdue(now: Long, lastCheckAt: Long?, checkIntervalMillis: Long, lastFeedAt: Long?, feedIntervalMillis: Long?): Overdue =
    Overdue(
        check = lastCheckAt == null || now - lastCheckAt >= checkIntervalMillis,
        feed = feedIntervalMillis != null && (lastFeedAt == null || now - lastFeedAt >= feedIntervalMillis),
    )

/**
 * Настройки службы, которые выбирает пользователь (docs/07, «Локальные настройки»: `vpn_checks_while_asleep`,
 * `log_retention_days`, `vpn_block_notice`, `vpn_block_checks`, `vpn_always_on_pause`, `vpn_connect_on_boot`). Интерфейс передаёт их службе (MSG_SET_SETTINGS) при
 * запуске и при изменении; служба хранит их сама — always-on и плитка поднимают её без интерфейса.
 */
data class ServiceSettings(
    /** Проверять подключение, когда телефон спит: будильник раз в 15 мин будит телефон (расход батареи выше). */
    val checksWhileAsleep: Boolean,
    /** Срок хранения журнала службы и журнала переключений, дней (ServiceLog, SwitchJournal); 0 — «Не хранить» (в памяти). */
    val logRetentionDays: Int,
    /**
     * Уведомление блокировки (VPN не подключён, блокирующий VPN работает) в обычном канале «Состояние VPN»; false — в
     * беззвучном канале «Блокировка приложений (тихо)» (VpnNotifications.kt, [quietBlockNotice]).
     */
    val blockNotice: Boolean,
    /** Проверять, что блокирует провайдер, когда вариант не отвечает (BlockChecks.kt). */
    val blockChecks: Boolean,
    /**
     * «Пауза вместо отключения» при постоянной VPN Android (AlwaysOnHold.kt): «Отключить» оставляет интерфейс VPN без
     * туннеля — трафик напрямую (с «Блокировать соединения без VPN» — заблокирован), и Android не показывает
     * «Нет подключения к постоянной VPN»; false — «Отключить» закрывает интерфейс, и Android показывает предупреждение.
     */
    val alwaysOnPause: Boolean,
    /**
     * «Подключаться при включении телефона» (AutoStart.kt, BootReceiver): после BOOT_COMPLETED служба подключает VPN, как
     * «Подключить», по сохранённой ленте. Замена «Постоянной VPN» Android: другим VPN-приложениям не мешает.
     */
    val connectOnBoot: Boolean,
) {
    init {
        require(logRetentionDays in LOG_RETENTION_DAYS) { "log_retention_days $logRetentionDays is not one of $LOG_RETENTION_DAYS" }
    }

    fun toJson(): JSONObject = JSONObject()
        .put(KEY_CHECKS_WHILE_ASLEEP, checksWhileAsleep)
        .put(KEY_LOG_RETENTION_DAYS, logRetentionDays)
        .put(KEY_BLOCK_NOTICE, blockNotice)
        .put(KEY_BLOCK_CHECKS, blockChecks)
        .put(KEY_ALWAYS_ON_PAUSE, alwaysOnPause)
        .put(KEY_CONNECT_ON_BOOT, connectOnBoot)

    fun describe(): String = "$KEY_CHECKS_WHILE_ASLEEP=$checksWhileAsleep $KEY_LOG_RETENTION_DAYS=$logRetentionDays " +
        "$KEY_BLOCK_NOTICE=$blockNotice $KEY_BLOCK_CHECKS=$blockChecks $KEY_ALWAYS_ON_PAUSE=$alwaysOnPause " +
        "$KEY_CONNECT_ON_BOOT=$connectOnBoot"

    companion object {
        const val KEY_CHECKS_WHILE_ASLEEP = "checks_while_asleep"
        const val KEY_LOG_RETENTION_DAYS = "log_retention_days"
        const val KEY_BLOCK_NOTICE = "block_notice"
        const val KEY_BLOCK_CHECKS = "block_checks"
        const val KEY_ALWAYS_ON_PAUSE = "always_on_pause"
        const val KEY_CONNECT_ON_BOOT = "connect_on_boot"

        /**
         * Варианты срока — те же, что у локальной настройки интерфейса `log_retention_days` (local_settings.dart); 0 —
         * «Не хранить»: журнал службы и журнал переключений не пишутся на диск, только в память этого запуска.
         */
        val LOG_RETENTION_DAYS = listOf(0, 1, 3, 7, 14, 30)

        /**
         * По умолчанию — телефон не будим, журналы не храним (0, решение владельца 27.10.2026; до этого — 7 дней; у
         * существующих установок значение уже записано в файле и не меняется), уведомление блокировки в обычном канале,
         * проверки блокировок включены, «Пауза вместо отключения» при постоянной VPN включена (решение 28.10.2026: системное
         * предупреждение «Нет подключения к постоянной VPN» после «Отключить» раздражало; пауза видна на экране и в
         * уведомлении), подключение при включении телефона выключено (решение 29.10.2026: включает сам пользователь —
         * замена «Постоянной VPN» Android) — те же значения, что у локальных настроек интерфейса.
         */
        val DEFAULT = ServiceSettings(
            checksWhileAsleep = false, logRetentionDays = 0, blockNotice = true, blockChecks = true, alwaysOnPause = true,
            connectOnBoot = false,
        )

        /** Не та форма или незнакомое значение — [JSONException]. */
        fun fromJson(o: JSONObject): ServiceSettings {
            val days = o.getInt(KEY_LOG_RETENTION_DAYS)
            if (days !in LOG_RETENTION_DAYS) throw JSONException("$KEY_LOG_RETENTION_DAYS $days is not one of $LOG_RETENTION_DAYS")
            return ServiceSettings(
                checksWhileAsleep = o.getBoolean(KEY_CHECKS_WHILE_ASLEEP),
                logRetentionDays = days,
                blockNotice = o.getBoolean(KEY_BLOCK_NOTICE),
                blockChecks = o.getBoolean(KEY_BLOCK_CHECKS),
                alwaysOnPause = o.getBoolean(KEY_ALWAYS_ON_PAUSE),
                connectOnBoot = o.getBoolean(KEY_CONNECT_ON_BOOT),
            )
        }

        /** Все ключи файла настроек — в порядке [toJson]: по нему идут строки журнала (порядок ключей JSONObject не задан). */
        val KEYS = listOf(KEY_CHECKS_WHILE_ASLEEP, KEY_LOG_RETENTION_DAYS, KEY_BLOCK_NOTICE, KEY_BLOCK_CHECKS, KEY_ALWAYS_ON_PAUSE,
            KEY_CONNECT_ON_BOOT,
        )

        /**
         * Дописывает в [o] ключи, которых нет (файл от прежней версии), значениями [DEFAULT]; результат — «ключ=значение»
         * дописанных в порядке [KEYS], для журнала. Остальные значения сохраняются как есть.
         */
        fun addMissingDefaults(o: JSONObject): List<String> {
            val d = DEFAULT.toJson()
            return KEYS.filter { !o.has(it) }.map { k -> o.put(k, d.get(k)); "$k=${d.get(k)}" }
        }
    }
}

/**
 * Файл настроек службы (`noBackupFilesDir/vpn/settings.json`). Нет файла — значения по умолчанию записываются явно
 * (строка `info`); нет отдельного ключа (файл прежней версии) — значение по умолчанию этого ключа дописывается явно, прочие
 * сохраняются (строка `info`); испорчен — перезаписывается значениями по умолчанию (строка `warn`); не записать —
 * значения по умолчанию до перезапуска службы (строка `error`).
 */
class ServiceSettingsStore(private val file: TextFile, private val log: LogSink) {
    fun load(): ServiceSettings {
        val text = try {
            file.read()
        } catch (e: java.io.IOException) {
            log("error", "vpn service settings are not readable (${e.javaClass.simpleName}): the defaults work until the service restarts: ${ServiceSettings.DEFAULT.describe()}")
            return ServiceSettings.DEFAULT
        }
        if (text == null) {
            writeDefault("info", "vpn service settings default written")
            return ServiceSettings.DEFAULT
        }
        return try {
            val o = JSONObject(text)
            val added = ServiceSettings.addMissingDefaults(o)
            val s = ServiceSettings.fromJson(o)
            if (added.isEmpty()) {
                log("info", "vpn service settings: ${s.describe()}")
            } else {
                // Файл прежней версии без новых ключей: значения по умолчанию записываются явно, прежние — сохраняются.
                try {
                    save(s)
                    log("info", "vpn service settings default written: ${added.joinToString(" ")} (missing in the saved settings): ${s.describe()}")
                } catch (e: java.io.IOException) {
                    log("error", "vpn service settings defaults ${added.joinToString(" ")} are not saved (${e.javaClass.simpleName}): they work until the service restarts: ${s.describe()}")
                }
            }
            s
        } catch (e: JSONException) {
            writeDefault("warn", "vpn service settings were damaged (${e.javaClass.simpleName}): rewritten to the defaults")
            ServiceSettings.DEFAULT
        }
    }

    /** Сохраняет [s]. Отказ записи — исключение вызывающему (он пишет в журнал: значение работает до перезапуска). */
    fun save(s: ServiceSettings) = file.write(s.toJson().toString())

    private fun writeDefault(level: String, what: String) {
        try {
            file.write(ServiceSettings.DEFAULT.toJson().toString())
            log(level, "$what: ${ServiceSettings.DEFAULT.describe()}")
        } catch (e: java.io.IOException) {
            log("error", "$what, but not saved (${e.javaClass.simpleName}): the defaults work until the service restarts: ${ServiceSettings.DEFAULT.describe()}")
        }
    }
}
