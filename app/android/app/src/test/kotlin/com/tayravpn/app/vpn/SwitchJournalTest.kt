package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class SwitchJournalTest {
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

    private val log = mutableListOf<Pair<String, String>>()
    private val de = VariantRef("de-1/hy2", "de-1", "hysteria2", "Hysteria2", "DE", "Nuremberg")
    private val fi = VariantRef("fi-1/reality", "fi-1", "vless_reality", "VLESS Reality", "FI", "Helsinki")

    private var now = 100L

    private fun journal(f: TextFile, max: Int = SwitchJournal.DEFAULT_MAX, sink: LogSink = { l, m -> log += l to m }) =
        SwitchJournal(f, sink, retentionDays = 7, max = max, now = { now })

    private fun rec(at: Long, reason: SwitchReason = SwitchReason.CHECK_FAILED, result: String = SwitchRecord.OK) =
        SwitchRecord(at, de, fi, reason, probed = 3, answered = 2, millis = 85, result = result)

    @Test
    fun keepsTheLastRecordsAndSurvivesARestart() {
        val f = MemoryFile()
        val j = journal(f, max = 3)
        for (i in 1..5L) j.add(rec(i))
        assertEquals(listOf(3L, 4L, 5L), j.list().map { it.atMillis })
        val again = journal(f, max = 3)
        assertEquals(j.list(), again.list())
        assertEquals(rec(5), again.last())
        // Строка журнала службы — имена нод и профили, без адресов.
        assertTrue(log.any { it.second == "switch check_failed: de-1/hysteria2 -> fi-1/vless_reality probed=3 answered=2 millis=85 result=ok" })
    }

    @Test
    fun failedSelectionIsRecordedWithItsCode() {
        val j = journal(MemoryFile())
        j.add(SwitchRecord(1, de, null, SwitchReason.CHECK_FAILED, 2, 0, null, AutoCodes.NO_WORKING_ENDPOINT))
        assertNull(j.last()!!.to)
        assertTrue(log.single().first == "warn")
    }

    @Test
    fun damagedFileStartsANewJournal() {
        val j = journal(MemoryFile("{oops"))
        assertTrue(j.list().isEmpty())
        assertTrue(log.any { it.first == "error" && it.second.contains("damaged") })
    }

    @Test
    fun unknownRecordsAreSkippedWithAReason() {
        val f = MemoryFile()
        journal(f, sink = { _, _ -> }).add(rec(1))
        f.text = f.text!!.replace("]", """,{"at":2,"reason":"from_the_future","probed":0,"answered":0,"result":"ok"}]""")
        val j = journal(f)
        assertEquals(1, j.list().size)
        assertTrue(log.any { it.first == "warn" && it.second.contains("1 record(s)") })
    }

    @Test
    fun notSavedStaysInMemory() {
        val j = journal(MemoryFile(failWrite = true))
        j.add(rec(1))
        assertEquals(1, j.list().size)
        assertTrue(log.any { it.first == "error" && it.second.contains("not saved") })
    }

    @Test
    fun recordsOlderThanTheRetentionGoEvenBelowTheLimit() {
        val day = ServiceLog.DAY_MILLIS
        val f = MemoryFile()
        now = 10 * day
        val j = journal(f)
        j.add(rec(2 * day))
        j.add(rec(5 * day))
        // Срок 7 дней от 10-го дня: запись 2-го дня удаляется при добавлении, хотя предел (100) далёк.
        assertEquals(listOf(5 * day), j.list().map { it.atMillis })
        assertTrue(log.any { it.first == "info" && it.second == "switch journal: 1 record(s) older than 7 day(s) removed (log_retention_days)" })
        // Перезапуск через 3 дня: при загрузке удаляется и запись 5-го дня, файл переписан.
        now = 13 * day
        assertTrue(journal(f).list().isEmpty())
        assertEquals("[]", f.text)
        // Меньший срок — записи старше него удаляются сразу.
        val k = journal(f)
        k.add(rec(12 * day + 1))
        k.setRetentionDays(1)
        assertEquals(1, k.list().size)
        now = 14 * day
        k.setRetentionDays(1)
        assertTrue(k.list().isEmpty())
    }

    @Test
    fun doNotKeepHoldsThisRunInMemoryAndRemovesTheFile() {
        val f = MemoryFile()
        val j = journal(f)
        j.add(rec(now))
        assertTrue(f.text != null)
        // «Не хранить»: файл удаляется (строкой), записи этого запуска остаются, новые — только в памяти.
        j.setRetentionDays(0)
        assertNull(f.text)
        assertTrue(j.inMemory)
        assertTrue(log.any { it.first == "info" && it.second.contains("switch journal is not kept on disk any more (log_retention_days=0)") })
        j.add(rec(now + 1))
        assertNull(f.text)
        assertEquals(2, j.list().size)
        // Срок снова выбран — записи этого запуска записываются.
        j.setRetentionDays(3)
        assertTrue(f.text!!.contains("\"at\":${now + 1}"))
        // Служба запускается с «Не хранить», а файл остался — удаляется, прежние записи не читаются.
        j.setRetentionDays(0)
        f.text = "[]"
        val fresh = SwitchJournal(f, { l, m -> log += l to m }, retentionDays = 0, now = { now })
        assertNull(f.text)
        assertTrue(fresh.list().isEmpty())
        assertTrue(log.any { it.second == "switch journal is kept in memory only for this run (log_retention_days=0)" })
    }
}
