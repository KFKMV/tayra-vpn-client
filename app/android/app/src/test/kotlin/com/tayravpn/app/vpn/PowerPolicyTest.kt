package com.tayravpn.app.vpn

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class PowerPolicyTest {
    private class MemoryFile(var text: String? = null, val failWrite: Boolean = false) : TextFile {
        override fun read(): String? = text

        override fun delete(): Boolean {
            text = null
            return true
        }

        override fun write(text: String) {
            if (failWrite) throw IOException("disk full")
            this.text = text
        }
    }

    /**
     * Ключи и значения JSON без порядка: org.json тестов (org.json:json) хранит ключи в HashMap, на Android — в порядке
     * записи; файл сравнивается по содержимому.
     */
    private fun fields(json: String): Map<String, Any?> = JSONObject(json).let { o -> o.keys().asSequence().associateWith { o.get(it) } }

    private val auto = AutoParams.DEFAULT
    private val p = PowerParams.DEFAULT
    private val log = mutableListOf<Pair<String, String>>()

    @Test
    fun dozeWinsOverTheScreen() {
        assertEquals(PowerState.AWAKE, powerStateOf(interactive = true, deviceIdle = false))
        assertEquals(PowerState.SCREEN_OFF, powerStateOf(interactive = false, deviceIdle = false))
        assertEquals(PowerState.IDLE, powerStateOf(interactive = false, deviceIdle = true))
        assertEquals(PowerState.IDLE, powerStateOf(interactive = true, deviceIdle = true))
    }

    @Test
    fun screenOffChecksAreRarerAndNeverShorterThanAwake() {
        assertEquals(60_000L, checkDelay(PowerState.AWAKE, auto, p))
        assertEquals(300_000L, checkDelay(PowerState.SCREEN_OFF, auto, p))
        assertEquals(300_000L, checkDelay(PowerState.IDLE, auto, p))
        // Пауза во сне не короче обычной, даже если её задали меньше.
        val short = p.copy(asleepCheckIntervalMillis = 10_000)
        assertEquals(60_000L, checkDelay(PowerState.SCREEN_OFF, auto, short))
    }

    @Test
    fun wakeAlarmOnlyWhenAskedAsleepAndConnected() {
        assertEquals(900_000L, wakeAlarmDelay(PowerState.IDLE, checksWhileAsleep = true, connected = true, p))
        assertEquals(900_000L, wakeAlarmDelay(PowerState.SCREEN_OFF, checksWhileAsleep = true, connected = true, p))
        assertNull(wakeAlarmDelay(PowerState.AWAKE, checksWhileAsleep = true, connected = true, p))
        assertNull(wakeAlarmDelay(PowerState.IDLE, checksWhileAsleep = false, connected = true, p))
        assertNull(wakeAlarmDelay(PowerState.IDLE, checksWhileAsleep = true, connected = false, p))
    }

    @Test(expected = IllegalArgumentException::class)
    fun wakeAlarmCannotBeMoreFrequentThanAndroidAllows() {
        p.copy(wakeCheckIntervalMillis = 60_000)
    }

    @Test
    fun overdueCountsTheTimeAsleep() {
        // Последняя проверка 2 мин назад по часам с учётом сна — просрочена (интервал 60 с); лента — нет (60 мин).
        val o = overdue(now = 1_000_000, lastCheckAt = 880_000, checkIntervalMillis = 60_000, lastFeedAt = 900_000, feedIntervalMillis = 3_600_000)
        assertTrue(o.check)
        assertFalse(o.feed)
        // Ночь: и проверка, и лента.
        val night = overdue(now = 8 * 3_600_000L, lastCheckAt = 0, checkIntervalMillis = 60_000, lastFeedAt = 0, feedIntervalMillis = 3_600_000)
        assertEquals(Overdue(check = true, feed = true), night)
        // Не подключено — ленту не опрашиваем; проверок не было — просрочена.
        assertEquals(Overdue(check = true, feed = false), overdue(5, null, 60_000, null, null))
        assertEquals(Overdue(check = false, feed = true), overdue(10_000, 9_000, 60_000, null, 3_600_000))
    }

    @Test
    fun settingsDefaultIsWrittenExplicitlyOnFirstStart() {
        val f = MemoryFile()
        val s = ServiceSettingsStore(f, { l, m -> log += l to m }).load()
        assertEquals(ServiceSettings.DEFAULT, s)
        assertFalse(s.checksWhileAsleep)
        assertEquals(0, s.logRetentionDays)
        assertTrue(s.blockNotice)
        assertTrue(s.blockChecks)
        assertEquals(fields("""{"checks_while_asleep":false,"log_retention_days":0,"block_notice":true,"block_checks":true,"always_on_pause":true,"connect_on_boot":false}"""), fields(f.text!!))
        assertTrue(
            log.any {
                it.first == "info" && it.second.startsWith(
                    "vpn service settings default written: checks_while_asleep=false log_retention_days=0 block_notice=true block_checks=true",
                )
            },
        )
    }

    @Test
    fun existingRetentionIsKeptAndOnlyNewInstallsGetDoNotKeep() {
        // Установка, где срок уже записан явно (7 — прежнее значение по умолчанию), его сохраняет.
        val f = MemoryFile("""{"checks_while_asleep":false,"log_retention_days":7,"block_notice":true,"block_checks":true}""")
        assertEquals(7, ServiceSettingsStore(f, { l, m -> log += l to m }).load().logRetentionDays)
        assertTrue(f.text!!.contains("\"log_retention_days\":7"))
        // Новая установка — «Не хранить».
        assertEquals(0, ServiceSettingsStore(MemoryFile(), { l, m -> log += l to m }).load().logRetentionDays)
    }

    @Test
    fun settingsSurviveARestartAndDamageIsRewrittenVisibly() {
        val f = MemoryFile()
        val store = ServiceSettingsStore(f, { l, m -> log += l to m })
        store.save(ServiceSettings(checksWhileAsleep = true, logRetentionDays = 30, blockNotice = false, blockChecks = false, alwaysOnPause = false, connectOnBoot = true))
        assertEquals(
            ServiceSettings(checksWhileAsleep = true, logRetentionDays = 30, blockNotice = false, blockChecks = false, alwaysOnPause = false, connectOnBoot = true),
            ServiceSettingsStore(f, { l, m -> log += l to m }).load(),
        )
        f.text = "{broken"
        assertEquals(ServiceSettings.DEFAULT, ServiceSettingsStore(f, { l, m -> log += l to m }).load())
        assertTrue(log.any { it.first == "warn" && it.second.contains("damaged") })
        assertEquals(fields("""{"checks_while_asleep":false,"log_retention_days":0,"block_notice":true,"block_checks":true,"always_on_pause":true,"connect_on_boot":false}"""), fields(f.text!!))
        // Срок вне вариантов — тоже испорченный файл. «Не хранить» (0) — вариант.
        f.text = """{"checks_while_asleep":true,"log_retention_days":0,"block_notice":false,"block_checks":false}"""
        assertEquals(0, ServiceSettingsStore(f, { l, m -> log += l to m }).load().logRetentionDays)
        f.text = """{"checks_while_asleep":true,"log_retention_days":5,"block_notice":false,"block_checks":false}"""
        assertEquals(ServiceSettings.DEFAULT, ServiceSettingsStore(f, { l, m -> log += l to m }).load())
    }

    @Test
    fun settingsFromAnOlderVersionKeepTheirValuesAndGetTheNewDefaultsExplicitly() {
        // Файл версии без log_retention_days, block_notice и block_checks: прежнее значение остаётся, новые — по умолчанию,
        // записаны и видны в журнале.
        val f = MemoryFile("""{"checks_while_asleep":true}""")
        val s = ServiceSettingsStore(f, { l, m -> log += l to m }).load()
        assertEquals(ServiceSettings(checksWhileAsleep = true, logRetentionDays = 0, blockNotice = true, blockChecks = true, alwaysOnPause = true, connectOnBoot = false), s)
        assertEquals(fields("""{"checks_while_asleep":true,"log_retention_days":0,"block_notice":true,"block_checks":true,"always_on_pause":true,"connect_on_boot":false}"""), fields(f.text!!))
        assertTrue(
            log.any {
                it.first == "info" && it.second.startsWith(
                    "vpn service settings default written: log_retention_days=0 block_notice=true block_checks=true always_on_pause=true connect_on_boot=false (missing",
                )
            },
        )
        // Файл версии со сроком и уведомлением, но до проверок блокировок: дописываются block_checks и always_on_pause.
        val g = MemoryFile("""{"checks_while_asleep":false,"log_retention_days":30,"block_notice":false}""")
        assertEquals(
            ServiceSettings(checksWhileAsleep = false, logRetentionDays = 30, blockNotice = false, blockChecks = true, alwaysOnPause = true, connectOnBoot = false),
            ServiceSettingsStore(g, { l, m -> log += l to m }).load(),
        )
        assertEquals(
            fields("""{"checks_while_asleep":false,"log_retention_days":30,"block_notice":false,"block_checks":true,"always_on_pause":true,"connect_on_boot":false}"""),
            fields(g.text!!),
        )
        assertTrue(
            log.any {
                it.first == "info" && it.second.startsWith("vpn service settings default written: block_checks=true always_on_pause=true connect_on_boot=false (missing")
            },
        )
        // Файл версии до паузы при постоянной VPN: дописывается только always_on_pause — включённой (решение 28.10.2026).
        val h = MemoryFile("""{"checks_while_asleep":false,"log_retention_days":1,"block_notice":true,"block_checks":false}""")
        assertTrue(ServiceSettingsStore(h, { l, m -> log += l to m }).load().alwaysOnPause)
        assertTrue(log.any { it.first == "info" && it.second.startsWith("vpn service settings default written: always_on_pause=true connect_on_boot=false (missing") })
        // Файл версии до подключения при включении телефона: дописывается только connect_on_boot — выключенным
        // (решение 29.10.2026), явно и со строкой в журнале.
        val boot = MemoryFile("""{"checks_while_asleep":false,"log_retention_days":1,"block_notice":true,"block_checks":false,"always_on_pause":false}""")
        assertFalse(ServiceSettingsStore(boot, { l, m -> log += l to m }).load().connectOnBoot)
        assertTrue(boot.text!!.contains("\"connect_on_boot\":false"))
        assertTrue(log.any { it.first == "info" && it.second.startsWith("vpn service settings default written: connect_on_boot=false (missing") })
        // Не записалось — значение действует до перезапуска, строка error.
        val failed = ServiceSettingsStore(MemoryFile("""{"checks_while_asleep":true}""", failWrite = true), { l, m -> log += l to m }).load()
        assertEquals(ServiceSettings(checksWhileAsleep = true, logRetentionDays = 0, blockNotice = true, blockChecks = true, alwaysOnPause = true, connectOnBoot = false), failed)
        assertTrue(log.any { it.first == "error" && it.second.contains("block_checks=true always_on_pause=true connect_on_boot=false are not saved") })
    }

    @Test
    fun unsavedDefaultIsAnError() {
        val s = ServiceSettingsStore(MemoryFile(failWrite = true), { l, m -> log += l to m }).load()
        assertEquals(ServiceSettings.DEFAULT, s)
        assertTrue(log.any { it.first == "error" && it.second.contains("not saved") })
    }
}
