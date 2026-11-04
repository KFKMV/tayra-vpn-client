package com.tayravpn.app.vpn

import android.util.Log
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.text.ParseException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Свёртка подряд идущих одинаковых строк журнала (docs/03-storage-and-secrets.md, «Журнал»; та же схема — у журнала
 * интерфейса, app/lib/src/log.dart). Строки одинаковы, если совпадают уровень, тег и шаблон текста: числа (в том числе
 * время, версии, номера) заменены на `#`, ключи входов вида `узел/вход` — на `<key>`. Свёрнутая строка — текст первой,
 * `×N`, время первой и последней и, если ключи входов менялись, их список: свёрнутое видно, а не пропадает молча.
 */
object LogFold {
    private val keyRe = Regex("""[A-Za-z0-9._-]+/[A-Za-z0-9._-]+""")
    private val numberRe = Regex("""\d+""")

    /** Ключей в списке свёрнутой строки не больше: дальше — числом. */
    const val MAX_KEYS = 10

    fun template(level: String, tag: String, message: String): String =
        "$level $tag ${numberRe.replace(keyRe.replace(message, "<key>"), "#")}"

    fun keys(message: String): List<String> = keyRe.findAll(message).map { it.value }.toList()

    /** Хвост свёрнутой строки: « ×N (first …, last …)» и список ключей, если они менялись. */
    fun suffix(count: Int, first: String, last: String, keys: List<String>, moreKeys: Int, keysVaried: Boolean): String {
        val k = if (!keysVaried) "" else " keys: ${keys.joinToString(", ")}${if (moreKeys > 0) " +$moreKeys more" else ""}"
        return " ×$count (first $first, last $last)$k"
    }

    /** Время последнего повтора свёрнутой строки; не свёрнута — null. */
    val lastRe = Regex(""" ×\d+ \(first \S+, last (\S+)\)""")
}

/**
 * Журнал службы :vpn и ядра в файле (docs/03-storage-and-secrets.md, «Журнал»): без adb причину отказа на телефоне иначе
 * не узнать. Строки те же, что в logcat (без адресов, ключей и UUID: служба их не пишет, ядро чистит redact), перед
 * выгрузкой в поддержку интерфейс ещё раз чистит их по шаблонам (redact.dart).
 *
 * Файл `noBackupFilesDir/vpn/service.log`, при [maxBytes] — переименовывается в `service.log.1` (прежний `.1`
 * удаляется): на диске не больше двух частей. Пишет только процесс :vpn (поток tayra-log, по порядку), читает —
 * интерфейс ([readTail], VpnHostApi.serviceLog) прямо из файла: журнал виден и когда служба не отвечает. Необработанное
 * исключение процесса :vpn пишется сюда синхронно со стеком ([installCrashHandler]) — так видно, почему служба упала.
 *
 * Подряд идущие одинаковые строки ([LogFold]) сворачиваются: последняя строка файла переписывается на месте с `×N`, так
 * что файл всегда полон (сбой процесса не теряет счёт). Свёртка — в пределах жизни процесса :vpn: первая строка после
 * перезапуска пишется отдельно.
 *
 * Срок хранения ([setRetentionDays], локальная настройка `log_retention_days`, по умолчанию для новых установок —
 * «Не хранить», 0; docs/07): строки старше него удаляются, даже если [maxBytes] не набран, — когда служба передала срок
 * (загрузила свои настройки) и затем раз в час при записи; удалённое — строка `info` с числом. Пока срок не передан
 * (процесс поднял не служба, а, например, приёмник обновления), действует только предел размера; при чтении
 * [readTail] строки старше срока интерфейса не выдаются.
 *
 * **«Не хранить» (0, решение владельца 27.10.2026).** Журнал не пишется на диск: строки — в памяти процесса :vpn
 * ([memoryTail]), не больше [maxBytes] (старые вытесняются), с той же свёрткой; выгрузка берёт их у службы
 * (VpnIpc.MSG_SERVICE_LOG). Так «Отправить журнал» сразу после проблемы что-то содержит, а после конца процесса
 * журнала нет. Режим известен с первой строки: [initialDays] — срок из файла настроек службы (её нет — новая
 * установка, значение по умолчанию 0); при выборе «Не хранить» файлы удаляются (строки этого запуска остаются в
 * памяти), при выборе срока — строки этого запуска из памяти пишутся в файл; и то и другое — строкой в журнале.
 * Необработанное исключение при «Не хранить» — тоже только в памяти и в logcat.
 *
 * Запись не удалась (диск) — строка в logcat, служба работает дальше: журнал — для диагностики, не для работы.
 */
class ServiceLog(
    dir: File,
    private val maxBytes: Long = DEFAULT_MAX_BYTES,
    private val now: () -> Long = System::currentTimeMillis,
    initialDays: Int? = peekRetentionDays(dir),
) {
    private val file = File(dir, NAME)
    private val old = File(dir, "$NAME.1")
    private val writer = Executors.newSingleThreadExecutor { r -> Thread(r, "tayra-log").apply { isDaemon = true } }

    /** Начало этого запуска: при переходе на «Не хранить» в память берутся строки файла не старше него. */
    private val startedAt = now()

    // «Не хранить» (под монитором объекта): строки в памяти вместо файла, [memoryBytes] — их размер в байтах UTF-8.
    private var memoryOnly = initialDays == null || initialDays == 0
    private val memory = ArrayDeque<String>()
    private var memoryBytes = 0L
    private var memoryLastOurs = false

    @Volatile private var failed = false

    @Volatile private var crashHandler = false

    // Свёртка (под монитором объекта): начало и конец последней строки в файле, её шаблон и повторы.
    private var lastStart = -1L
    private var lastEnd = -1L
    private var lastTemplate = ""
    private var firstLine = ""
    private var firstAt = ""
    private var repeats = 0
    private val foldKeys = LinkedHashSet<String>()
    private var foldFirstKeys = emptySet<String>()
    private var moreKeys = 0

    // Срок хранения (под монитором объекта): null — не передан службой, см. описание класса.
    private var retentionDays: Int? = null
    private var prunedAt = 0L

    init {
        if (memoryOnly) {
            val why = if (initialDays == null) "no service settings yet, the default" else "the service settings"
            append(startedAt, "info", TAG, "service log is kept in memory only, not on disk (log_retention_days=0 from $why)")
        }
    }

    /** Строка «время уровень тег: текст» — в файл, по порядку, с потока tayra-log. */
    fun write(level: String, tag: String, message: String) {
        val at = now()
        try {
            writer.execute { append(at, level, tag, message) }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "service log is closed: line not written")
        }
    }

    /** Ждёт, пока поток записи выполнит всё переданное (тесты). */
    internal fun drain() {
        writer.submit {}.get()
    }

    /** Синхронно (сбой процесса: поток записи может не успеть). */
    fun writeNow(level: String, tag: String, message: String) = append(now(), level, tag, message)

    /**
     * Срок хранения из настроек службы (`log_retention_days`): сразу удаляет строки старше него (на потоке записи), дальше
     * — раз в час при записи. 0 — «Не хранить»: файлы удаляются, строки этого запуска остаются в памяти; срок после «Не
     * хранить» — строки памяти пишутся в файл (см. описание класса).
     */
    fun setRetentionDays(days: Int) {
        require(days >= 0) { "retention must not be negative" }
        try {
            writer.execute {
                synchronized(this) {
                    retentionDays = days
                    if (days == 0 && !memoryOnly) toMemory() else if (days > 0 && memoryOnly) toFile(days)
                    prune()
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "service log is closed: retention not applied")
        }
    }

    /** Строки журнала в памяти («Не хранить»), старые первыми, не больше [maxLines]; в режиме файла — пусто. */
    @Synchronized
    fun memoryTail(maxLines: Int = 2000): List<String> {
        val lines = memory.toList()
        return if (lines.size <= maxLines) lines else lines.takeLast(maxLines)
    }

    /** Журнал — только в памяти («Не хранить»). */
    @get:Synchronized
    val inMemory: Boolean get() = memoryOnly

    /** «Не хранить» выбран: строки этого запуска из файла — в память, файлы удаляются (под монитором). */
    private fun toMemory() {
        val at = now()
        var kept = 0
        var failed: String? = null
        try {
            val lines = listOf(old, file).filter { it.isFile }.flatMap { it.readLines() }
            for (l in keepRecent(lines, startedAt)) {
                memoryAdd(l)
                kept++
            }
        } catch (e: IOException) {
            failed = e.javaClass.simpleName
        }
        memoryOnly = true
        memoryLastOurs = false
        lastStart = -1
        val removed = listOf(old, file).filter { it.exists() }
        val notRemoved = removed.filter { !it.delete() }
        if (failed != null) append(at, "error", TAG, "service log lines of this run are not read from the file ($failed): they are not in memory")
        if (notRemoved.isEmpty()) {
            append(at, "info", TAG, "service log is not kept on disk any more (log_retention_days=0): ${removed.size} file(s) removed, " +
                "$kept line(s) of this run stay in memory")
        } else {
            Log.e(TAG, "service log files are not removed: ${notRemoved.joinToString { it.name }}")
            append(at, "error", TAG, "service log is not kept on disk any more (log_retention_days=0), but " +
                "${notRemoved.size} file(s) are not removed")
        }
    }

    /** Срок выбран после «Не хранить»: строки памяти — в файл, дальше запись в файл (под монитором). */
    private fun toFile(days: Int) {
        val at = now()
        val lines = memory.toList()
        memoryOnly = false
        memory.clear()
        memoryBytes = 0
        memoryLastOurs = false
        lastStart = -1
        lastTemplate = ""
        try {
            file.parentFile?.let { if (!it.isDirectory && !it.mkdirs()) throw IOException("cannot create the log dir") }
            if (lines.isNotEmpty()) file.appendText(lines.joinToString("\n", postfix = "\n"))
        } catch (e: IOException) {
            Log.e(TAG, "service log lines of this run are not written: ${e.message}")
            append(at, "error", TAG, "service log is kept on disk again for $days day(s), but ${lines.size} line(s) of this run " +
                "are not written (${e.javaClass.simpleName})")
            return
        }
        append(at, "info", TAG, "service log is kept on disk again for $days day(s): ${lines.size} line(s) of this run written")
    }

    private fun memoryAdd(line: String) {
        memory.addLast(line)
        memoryBytes += line.toByteArray(Charsets.UTF_8).size + 1
        while (memoryBytes > maxBytes && memory.size > 1) {
            memoryBytes -= memory.removeFirst().toByteArray(Charsets.UTF_8).size + 1
        }
    }

    /** Строка журнала в памяти («Не хранить»): та же свёртка, что в файле. */
    private fun appendMemory(at: Long, level: String, tag: String, text: String, template: String) {
        if (template == lastTemplate && memoryLastOurs && memory.isNotEmpty()) {
            repeats++
            addKeys(LogFold.keys(text))
            val line = firstLine + LogFold.suffix(repeats, firstAt, stamp(at), foldKeys.toList(), moreKeys, foldKeys != foldFirstKeys)
            memoryBytes -= memory.removeLast().toByteArray(Charsets.UTF_8).size + 1
            memoryAdd(line)
            return
        }
        val line = format(at, level, tag, text).removeSuffix("\n")
        memoryAdd(line)
        memoryLastOurs = true
        lastTemplate = template
        firstLine = line
        firstAt = line.substringBefore(' ')
        repeats = 1
        foldKeys.clear()
        moreKeys = 0
        addKeys(LogFold.keys(text))
        foldFirstKeys = foldKeys.toSet()
    }

    @Synchronized
    private fun append(at: Long, level: String, tag: String, message: String) {
        if (memoryOnly) {
            val text = message.replace("\n", " | ")
            appendMemory(at, level, tag, text, LogFold.template(level, tag, text))
            return
        }
        try {
            file.parentFile?.let { if (!it.isDirectory && !it.mkdirs()) throw IOException("cannot create the log dir") }
            if (retentionDays != null && at - prunedAt >= PRUNE_INTERVAL_MILLIS) prune()
            val text = message.replace("\n", " | ")
            val template = LogFold.template(level, tag, text)
            if (template == lastTemplate && lastStart >= 0 && file.length() == lastEnd) {
                fold(at, text)
            } else {
                val line = format(at, level, tag, text)
                if (file.length() + line.length > maxBytes) {
                    if (old.exists() && !old.delete()) throw IOException("cannot remove the old service log")
                    if (file.exists() && !file.renameTo(old)) throw IOException("cannot rotate the service log")
                }
                lastStart = file.length()
                file.appendText(line)
                lastEnd = file.length()
                lastTemplate = template
                firstLine = line.removeSuffix("\n")
                firstAt = line.substringBefore(' ')
                repeats = 1
                foldKeys.clear()
                moreKeys = 0
                addKeys(LogFold.keys(text))
                foldFirstKeys = foldKeys.toSet()
            }
            failed = false
        } catch (e: IOException) {
            lastStart = -1
            // Один раз на серию отказов: иначе каждая строка журнала — ещё одна строка об отказе.
            if (!failed) Log.e(TAG, "service log is not written: ${e.message}")
            failed = true
        }
    }

    /** Повтор последней строки: она переписывается на месте с новым ×N и временем последнего повтора. */
    private fun fold(at: Long, text: String) {
        repeats++
        addKeys(LogFold.keys(text))
        val line = firstLine + LogFold.suffix(repeats, firstAt, stamp(at), foldKeys.toList(), moreKeys, foldKeys != foldFirstKeys) + "\n"
        val bytes = line.toByteArray(Charsets.UTF_8)
        RandomAccessFile(file, "rw").use { f ->
            f.setLength(lastStart)
            f.seek(lastStart)
            f.write(bytes)
        }
        lastEnd = lastStart + bytes.size
    }

    private fun addKeys(keys: List<String>) {
        for (k in keys) {
            if (k in foldKeys) continue
            if (foldKeys.size < LogFold.MAX_KEYS) foldKeys += k else moreKeys++
        }
    }

    /**
     * Удаляет строки старше срока (под монитором объекта); удалённое — строкой `info` в журнале. [prunedAt] ставится
     * до записи этой строки, поэтому [append] не зовёт prune повторно.
     */
    private fun prune() {
        val days = retentionDays ?: return
        // «Не хранить»: файла нет, память ограничена размером (строки старше срока появиться не успевают).
        if (days == 0 || memoryOnly) return
        val at = now()
        prunedAt = at
        val cutoff = at - days * DAY_MILLIS
        var removed = 0
        try {
            for (part in listOf(old, file)) {
                if (!part.isFile) continue
                val lines = part.readLines()
                val kept = keepRecent(lines, cutoff)
                if (kept.size == lines.size) continue
                removed += lines.size - kept.size
                if (kept.isEmpty()) {
                    if (!part.delete()) throw IOException("cannot remove ${part.name}")
                } else {
                    val tmp = File(part.path + ".tmp")
                    tmp.writeText(kept.joinToString("\n", postfix = "\n"))
                    if (!tmp.renameTo(part)) throw IOException("cannot replace ${part.name}")
                }
                if (part == file) lastStart = -1
            }
        } catch (e: IOException) {
            lastStart = -1
            Log.e(TAG, "service log: old lines are not removed: ${e.message}")
            append(at, "error", TAG, "old lines are not removed (${e.javaClass.simpleName}): retention $days day(s)")
            return
        }
        if (removed > 0) {
            append(at, "info", TAG, "$removed line(s) older than $days day(s) removed (log_retention_days)")
        }
    }

    /**
     * Перехват необработанных исключений процесса :vpn: место и стек — в файл, затем — прежний обработчик (система
     * завершает процесс как обычно, сбой не скрывается). Стек — через [Redact.line]: в тексте исключения бывает адрес
     * («Unable to resolve host "…"»), а кадры стека и имена классов исключений очистка оставляет.
     */
    fun installCrashHandler() {
        synchronized(this) {
            if (crashHandler) return
            crashHandler = true
        }
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            writeNow(
                "error",
                "TayraCrash",
                "uncaught exception in thread ${t.name}: ${Redact.line(Log.getStackTraceString(e))}",
            )
            previous?.uncaughtException(t, e)
        }
    }

    companion object {
        private const val TAG = "TayraServiceLog"

        @Volatile private var instance: ServiceLog? = null

        /**
         * Один журнал на процесс :vpn: его пишут служба и приёмник обновления (PackageReplacedReceiver) — строки идут
         * одним потоком по порядку, а не двумя записывающими в один файл.
         */
        fun shared(dir: File): ServiceLog = instance ?: synchronized(this) {
            instance ?: ServiceLog(dir).also { instance = it }
        }
        const val NAME = "service.log"

        /**
         * Срок хранения из файла настроек службы (`settings.json` рядом, ServiceSettingsStore) — только чтение: журнал
         * знает режим («Не хранить» или файл) с первой строки, до того как служба загрузит настройки. Файла нет или он
         * не читается — null (новая установка: «Не хранить» по умолчанию; испорченный файл служба сама перепишет
         * значениями по умолчанию).
         */
        fun peekRetentionDays(dir: File): Int? = try {
            val f = File(dir, SETTINGS_FILE)
            if (!f.isFile) null else org.json.JSONObject(f.readText()).optInt(ServiceSettings.KEY_LOG_RETENTION_DAYS, -1).takeIf { it >= 0 }
        } catch (e: IOException) {
            Log.w(TAG, "service settings are not readable for the log mode: ${e.message}")
            null
        } catch (e: org.json.JSONException) {
            Log.w(TAG, "service settings are damaged for the log mode: ${e.message}")
            null
        }

        /** Файл настроек службы в той же папке `vpn` (TayraVpnService.settingsStore). */
        const val SETTINGS_FILE = "settings.json"

        /** Часть журнала на диске: 256 КБ — несколько дней обычной работы, вместе с `.1` — до 512 КБ. */
        const val DEFAULT_MAX_BYTES = 256L * 1024

        const val DAY_MILLIS = 24L * 60 * 60 * 1000

        /** Как часто при записи проверяется срок хранения. */
        const val PRUNE_INTERVAL_MILLIS = 60L * 60 * 1000

        private fun stampFormat() =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }

        fun stamp(atMillis: Long): String = stampFormat().format(Date(atMillis))

        fun format(atMillis: Long, level: String, tag: String, message: String): String =
            "${stamp(atMillis)} ${level.uppercase(Locale.ROOT)} $tag: ${message.replace("\n", " | ")}\n"

        /** Время строки: у свёрнутой — последнего повтора, иначе — в начале строки; не разобрать — null. */
        fun lineTime(line: String): Long? {
            val s = LogFold.lastRe.find(line)?.groupValues?.get(1) ?: line.substringBefore(' ')
            return try {
                stampFormat().parse(s)?.time
            } catch (e: ParseException) {
                null
            }
        }

        /** Строки не старше [cutoff]; строка без времени относится к предыдущей (её судьба — как у предыдущей). */
        fun keepRecent(lines: List<String>, cutoff: Long): List<String> {
            var keep = true
            return lines.filter { l ->
                lineTime(l)?.let { keep = it >= cutoff }
                keep
            }
        }

        /**
         * Последние строки журнала службы (обе части, старые первыми), не больше [maxLines], без строк старше
         * [retentionDays] дней (их удалит служба при следующей проверке срока): сколько не выдано — первой строкой.
         * Файла нет — пусто. Не читается — IOException вызывающему (интерфейс пишет причину в выгрузку).
         */
        fun readTail(dir: File, retentionDays: Int, maxLines: Int = 2000, now: Long = System.currentTimeMillis()): List<String> {
            require(retentionDays >= 1) { "retention must be at least one day" }
            val lines = mutableListOf<String>()
            for (f in listOf(File(dir, "$NAME.1"), File(dir, NAME))) {
                if (f.isFile) lines += f.readLines()
            }
            val recent = keepRecent(lines, now - retentionDays * DAY_MILLIS)
            val tail = recent.takeLast(maxLines)
            val hidden = lines.size - recent.size
            return if (hidden == 0) tail else listOf("$hidden service log line(s) older than $retentionDays day(s) are not shown") + tail
        }
    }
}
