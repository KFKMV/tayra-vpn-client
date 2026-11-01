package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class ServiceLogTest {
    private val day = ServiceLog.DAY_MILLIS

    @Test
    fun linesGoToTheFileInOrderAndRotate() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        val log = ServiceLog(dir, maxBytes = 200, initialDays = 7)
        for (i in 1..10) log.writeNow("info", "TayraVpn", "line $i\nsecond part ${"x".repeat(i)}")
        val tail = ServiceLog.readTail(dir, retentionDays = 7)
        // Две части на диске, старые строки первыми, перевод строки в тексте — « | ».
        assertTrue(File(dir, "service.log.1").isFile)
        assertTrue(tail.last().endsWith("INFO TayraVpn: line 10 | second part xxxxxxxxxx"))
        assertTrue(tail.size < 10)
        assertEquals(tail.sortedBy { it.substringAfter("line ").substringBefore(" ").toInt() }, tail)
        assertEquals(listOf(tail.last()), ServiceLog.readTail(dir, retentionDays = 7, maxLines = 1))
        dir.deleteRecursively()
    }

    @Test
    fun noFileIsAnEmptyLog() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        assertTrue(ServiceLog.readTail(dir, retentionDays = 7).isEmpty())
        dir.deleteRecursively()
    }

    @Test
    fun formatIsUtcWithLevel() {
        assertEquals("1970-01-01T00:00:01.000Z WARN TayraCore: x\n", ServiceLog.format(1000, "warn", "TayraCore", "x"))
    }

    @Test
    fun equalLinesFoldInPlaceWithCountAndTimes() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        var now = 1000L
        val log = ServiceLog(dir, now = { now }, initialDays = 7)
        log.writeNow("warn", "TayraCore", "xray: core: Xray 26.3.27 started")
        now = 2000
        log.writeNow("warn", "TayraCore", "xray: core: Xray 26.3.27 started")
        now = 3000
        // Отличается только числами — та же строка.
        log.writeNow("error", "TayraCore", "sing-box: ERROR[0000] [198213918 0ms] router: dial UDP connection: invalid argument")
        now = 4000
        log.writeNow("error", "TayraCore", "sing-box: ERROR[0002] [3159479348 0ms] router: dial UDP connection: invalid argument")
        now = 5000
        log.writeNow("error", "TayraCore", "sing-box: ERROR[0004] [69209227 0ms] router: dial UDP connection: invalid argument")
        // Другой тег — другая строка.
        log.writeNow("error", "TayraVpn", "sing-box: ERROR[0004] [69209227 0ms] router: dial UDP connection: invalid argument")
        assertEquals(
            listOf(
                "1970-01-01T00:00:01.000Z WARN TayraCore: xray: core: Xray 26.3.27 started ×2 " +
                    "(first 1970-01-01T00:00:01.000Z, last 1970-01-01T00:00:02.000Z)",
                "1970-01-01T00:00:03.000Z ERROR TayraCore: sing-box: ERROR[0000] [198213918 0ms] router: dial UDP connection: " +
                    "invalid argument ×3 (first 1970-01-01T00:00:03.000Z, last 1970-01-01T00:00:05.000Z)",
                "1970-01-01T00:00:05.000Z ERROR TayraVpn: sing-box: ERROR[0004] [69209227 0ms] router: dial UDP connection: invalid argument",
            ),
            File(dir, ServiceLog.NAME).readLines(),
        )
        dir.deleteRecursively()
    }

    @Test
    fun linesThatDifferInEndpointKeysFoldAndListTheKeys() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        val log = ServiceLog(dir, now = { 0L }, initialDays = 7)
        for (n in listOf("de-1", "fi-2", "nl-3")) log.writeNow("info", "TayraCore", "tunnel endpoint $n/trojan-ws: probe failed")
        assertEquals(
            listOf(
                "1970-01-01T00:00:00.000Z INFO TayraCore: tunnel endpoint de-1/trojan-ws: probe failed ×3 " +
                    "(first 1970-01-01T00:00:00.000Z, last 1970-01-01T00:00:00.000Z) keys: de-1/trojan-ws, fi-2/trojan-ws, nl-3/trojan-ws",
            ),
            File(dir, ServiceLog.NAME).readLines(),
        )
        dir.deleteRecursively()
    }

    @Test
    fun linesOlderThanTheRetentionAreRemovedBelowTheSizeLimit() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        var now = 1 * day
        val log = ServiceLog(dir, maxBytes = 1000, now = { now }, initialDays = 7)
        log.writeNow("info", "TayraVpn", "first day ${"a".repeat(600)}")
        now = 2 * day
        // Не помещается — первая часть уходит в .1.
        log.writeNow("info", "TayraVpn", "second day ${"b".repeat(600)}")
        now = 3 * day
        log.writeNow("info", "TayraVpn", "tick 1")
        now = 9 * day
        log.writeNow("info", "TayraVpn", "tick 2")
        assertTrue(File(dir, "service.log.1").isFile)
        // Срок не передан службой — строки остаются; при чтении старше срока интерфейса не выдаются, их число — первой строкой.
        assertEquals(
            listOf("1 service log line(s) older than 7 day(s) are not shown"),
            ServiceLog.readTail(dir, retentionDays = 7, now = now).take(1),
        )
        log.setRetentionDays(7)
        log.drain()
        // Срок от 9-го дня — со 2-го: .1 (1-й день) удалена целиком, строка 2-го дня осталась, свёрнутая строка «tick»
        // живёт по последнему повтору (9-й день).
        assertFalse(File(dir, "service.log.1").exists())
        val lines = File(dir, ServiceLog.NAME).readLines()
        assertEquals(3, lines.size)
        assertTrue(lines[0].contains("second day"))
        assertTrue(lines[1].contains("tick 1 ×2"))
        assertTrue(lines[2].endsWith("INFO TayraServiceLog: 1 line(s) older than 7 day(s) removed (log_retention_days)"))
        // Дальше срок проверяется раз в час при записи.
        now = 10 * day + 1
        log.writeNow("info", "TayraVpn", "later")
        val after = File(dir, ServiceLog.NAME).readLines()
        assertFalse(after.any { it.contains("second day") })
        assertTrue(after.last().endsWith("later"))
        dir.deleteRecursively()
    }

    @Test
    fun lineTimeOfAFoldedLineIsItsLastRepeat() {
        val folded = "1970-01-01T00:00:01.000Z INFO T: x ×2 (first 1970-01-01T00:00:01.000Z, last 1970-01-01T00:00:09.000Z)"
        assertEquals(9000L, ServiceLog.lineTime(folded))
        assertEquals(1000L, ServiceLog.lineTime("1970-01-01T00:00:01.000Z INFO T: x"))
        assertEquals(null, ServiceLog.lineTime("no time here"))
        // Строка без времени — вместе с предыдущей.
        assertEquals(listOf("1970-01-01T00:00:09.000Z INFO T: y", "tail"),
            ServiceLog.keepRecent(listOf("1970-01-01T00:00:01.000Z INFO T: x", "lost", "1970-01-01T00:00:09.000Z INFO T: y", "tail"), 5000))
    }

    @Test
    fun doNotKeepWritesNothingToDiskAndKeepsThisRunInMemory() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        // Новая установка: настроек службы ещё нет — «Не хранить» по умолчанию, видно первой строкой.
        assertEquals(null, ServiceLog.peekRetentionDays(dir))
        val log = ServiceLog(dir, maxBytes = 300, now = { 0L })
        assertTrue(log.inMemory)
        log.writeNow("error", "TayraVpn", "tunnel start failed: code=x")
        log.writeNow("error", "TayraVpn", "tunnel start failed: code=x")
        assertFalse(File(dir, ServiceLog.NAME).exists())
        val lines = log.memoryTail()
        assertTrue(lines[0].contains("service log is kept in memory only, not on disk (log_retention_days=0 from no service settings yet, the default)"))
        // Ошибки — в памяти, со свёрткой, как в файле.
        assertTrue(lines[1].contains("ERROR TayraVpn: tunnel start failed: code=x ×2"))
        // Предел размера — как у части файла: старые строки вытесняются.
        for (i in 1..20) log.writeNow("info", "TayraVpn", "line $i ${"x".repeat(i)}")
        val tail = log.memoryTail()
        assertTrue(tail.sumOf { it.length + 1 } <= 300)
        assertTrue(tail.last().endsWith("line 20 ${"x".repeat(20)}"))
        dir.deleteRecursively()
    }

    @Test
    fun choosingDoNotKeepRemovesTheFilesAndAPeriodWritesThisRunBack() {
        val dir = Files.createTempDirectory("tayra-log").toFile()
        File(dir, "settings.json").writeText("""{"log_retention_days":7}""")
        assertEquals(7, ServiceLog.peekRetentionDays(dir))
        var now = 10 * day
        // Строка прошлого запуска (до создания журнала этого процесса) — в памяти её не будет.
        File(dir, ServiceLog.NAME).writeText(ServiceLog.format(1 * day, "info", "TayraVpn", "old run"))
        val log = ServiceLog(dir, now = { now })
        assertFalse(log.inMemory)
        log.writeNow("info", "TayraVpn", "this run")
        log.setRetentionDays(0)
        log.drain()
        assertFalse(File(dir, ServiceLog.NAME).exists())
        assertFalse(File(dir, "service.log.1").exists())
        val mem = log.memoryTail()
        assertTrue(mem.any { it.endsWith("this run") })
        assertFalse(mem.any { it.endsWith("old run") })
        assertTrue(mem.last().contains("service log is not kept on disk any more (log_retention_days=0): 1 file(s) removed, 1 line(s) of this run stay in memory"))
        now += 1000
        log.writeNow("info", "TayraVpn", "in memory")
        assertFalse(File(dir, ServiceLog.NAME).exists())
        // Срок снова выбран — строки этого запуска уходят в файл, дальше запись в файл.
        log.setRetentionDays(3)
        log.drain()
        val file = File(dir, ServiceLog.NAME).readLines()
        assertTrue(file.any { it.endsWith("in memory") })
        assertTrue(file.last().contains("service log is kept on disk again for 3 day(s)"))
        assertTrue(log.memoryTail().isEmpty())
        dir.deleteRecursively()
    }

    @Test
    fun theMemoryLogTravelsCompressedAndBounded() {
        val lines = (1..2000).map { "2026-10-27T14:24:56.286Z INFO TayraVpn: line $it" }
        assertEquals(lines, VpnIpc.gunzipLines(VpnIpc.gzipLines(lines)))
        assertEquals(emptyList<String>(), VpnIpc.gunzipLines(VpnIpc.gzipLines(emptyList())))
        // Не помещается — старые отбрасываются, сколько — первой строкой.
        val random = java.util.Random(1)
        val noisy = (1..400).map { (1..300).map { ('a' + random.nextInt(26)) }.joinToString("") }
        val back = VpnIpc.gunzipLines(VpnIpc.gzipLines(noisy, maxBytes = 30_000))
        assertTrue(back.first(), back.first().endsWith("older service log line(s) are not passed (too large for one message)"))
        assertEquals(noisy.last(), back.last())
    }
}
