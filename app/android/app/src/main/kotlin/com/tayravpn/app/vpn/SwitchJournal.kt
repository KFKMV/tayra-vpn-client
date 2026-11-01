package com.tayravpn.app.vpn

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.IOException

/** Вариант в журнале переключений: имя ноды, место и профиль — без адресов, ключей и UUID. */
data class VariantRef(
    val key: String,
    val node: String,
    val profile: String,
    val label: String,
    val country: String,
    val city: String,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("key", key).put("node", node).put("profile", profile).put("label", label)
        .put("country", country).put("city", city)

    companion object {
        fun of(v: Variant) = VariantRef(v.key, v.node, v.profile, v.label, v.country, v.city)

        fun fromJson(o: JSONObject) = VariantRef(
            o.getString("key"), o.getString("node"), o.getString("profile"), o.getString("label"),
            o.getString("country"), o.getString("city"),
        )
    }
}

/**
 * Запись журнала переключений (VPN-system docs/19: «когда, с чего на что, причина, результат проверки»):
 * [probed] вариантов замерено, [answered] ответили, [millis] — замер выбранного; [result] — `ok` или код отказа.
 */
data class SwitchRecord(
    val atMillis: Long,
    val from: VariantRef?,
    val to: VariantRef?,
    val reason: SwitchReason,
    val probed: Int,
    val answered: Int,
    val millis: Long?,
    val result: String,
) {
    val ok: Boolean get() = result == OK

    /** Строка для журнала службы. */
    fun line(): String =
        "switch ${reason.code}: ${from?.let { "${it.node}/${it.profile}" } ?: "-"} -> " +
            "${to?.let { "${it.node}/${it.profile}" } ?: "-"} probed=$probed answered=$answered" +
            "${millis?.let { " millis=$it" } ?: ""} result=$result"

    fun toJson(): JSONObject = JSONObject()
        .put("at", atMillis)
        .put("reason", reason.code)
        .put("probed", probed)
        .put("answered", answered)
        .put("result", result)
        .also { o ->
            from?.let { o.put("from", it.toJson()) }
            to?.let { o.put("to", it.toJson()) }
            millis?.let { o.put("millis", it) }
        }

    companion object {
        const val OK = "ok"

        /** Незнакомая причина (запись новой версии) — [JSONException]: журнал читается без неё. */
        fun fromJson(o: JSONObject): SwitchRecord {
            val code = o.getString("reason")
            val reason = SwitchReason.entries.firstOrNull { it.code == code } ?: throw JSONException("unknown reason $code")
            return SwitchRecord(
                atMillis = o.getLong("at"),
                from = o.optJSONObject("from")?.let { VariantRef.fromJson(it) },
                to = o.optJSONObject("to")?.let { VariantRef.fromJson(it) },
                reason = reason,
                probed = o.getInt("probed"),
                answered = o.getInt("answered"),
                millis = if (o.has("millis")) o.getLong("millis") else null,
                result = o.getString("result"),
            )
        }
    }
}

/** Где лежит журнал: в приложении — файл процесса :vpn, в тестах — память. */
interface TextFile {
    /** null — файла нет. */
    fun read(): String?
    fun write(text: String)

    /** Удаляет файл; его и не было — true. Не удалось — false (вызывающий пишет это в журнал). */
    fun delete(): Boolean
}

class PlainFile(private val file: File) : TextFile {
    override fun read(): String? = if (file.isFile) file.readText() else null

    override fun delete(): Boolean = !file.exists() || file.delete()

    override fun write(text: String) {
        val dir = file.parentFile
        if (dir != null && !dir.isDirectory && !dir.mkdirs()) throw IOException("cannot create ${dir.name}")
        val tmp = File(file.path + ".tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(file)) throw IOException("cannot replace ${file.name}")
    }
}

/**
 * Журнал переключений службы (docs/03-storage-and-secrets.md): последние [max] записей, старые вытесняются; записи старше
 * срока хранения (`log_retention_days`, по умолчанию 7 дней — docs/07; [setRetentionDays]) удаляются при загрузке, при
 * добавлении и при смене срока, даже если [max] не набран, — строкой `info` с числом. Секретов в
 * нём нет (имя ноды, место, профиль), поэтому файл не шифруется; в резервную копию он не идёт (noBackupFilesDir).
 * Виден на экране состояния и уходит в диагностику для поддержки (VPN-system docs/10).
 *
 * Файл испорчен — журнал начинается заново со строкой `error`; запись не сохранилась — строка `error`, запись остаётся
 * в памяти до перезапуска службы. Не потокобезопасен: служба зовёт его с главного потока.
 *
 * «Не хранить» (срок 0, по умолчанию для новых установок; docs/03, «Срок хранения журналов»): файл не пишется — записи
 * этого запуска службы только в памяти (те же [max]), экран «Переключения подключения» показывает только их. При
 * выборе «Не хранить» файл удаляется (строкой в журнале), при выборе срока — записи памяти записываются в файл.
 */
class SwitchJournal(
    private val file: TextFile,
    private val log: LogSink,
    retentionDays: Int,
    private val max: Int = DEFAULT_MAX,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val records = ArrayDeque<SwitchRecord>()
    private var retentionDays = retentionDays

    init {
        require(max >= 1) { "max must be at least 1" }
        require(retentionDays >= 0) { "retention must not be negative" }
        if (retentionDays == 0) {
            // Файл мог остаться (служба не успела его удалить при выборе «Не хранить»): удалить, не читая.
            val left = try {
                file.read() != null
            } catch (e: IOException) {
                true
            }
            if (left) removeFile()
            log("info", "switch journal is kept in memory only for this run (log_retention_days=0)")
        } else {
            load()
            if (prune()) save()
        }
    }

    /** Журнал — только в памяти этого запуска («Не хранить»). */
    val inMemory: Boolean get() = retentionDays == 0

    /** Новый срок хранения из настроек службы: записи старше него удаляются сразу; 0 и обратно — см. описание класса. */
    fun setRetentionDays(days: Int) {
        require(days >= 0) { "retention must not be negative" }
        val was = retentionDays
        retentionDays = days
        if (days == 0) {
            if (was != 0) removeFile()
            return
        }
        if (was == 0) {
            log("info", "switch journal is kept on disk again for $days day(s): ${records.size} record(s) of this run saved")
            prune()
            save()
            return
        }
        if (prune()) save()
    }

    private fun removeFile() {
        val ok = try {
            file.delete()
        } catch (e: IOException) {
            false
        }
        if (ok) {
            log("info", "switch journal is not kept on disk any more (log_retention_days=0): the file is removed, " +
                "${records.size} record(s) of this run stay in memory")
        } else {
            log("error", "switch journal file is not removed (log_retention_days=0): the records are not written any more")
        }
    }

    /** Записи, старые первыми. */
    fun list(): List<SwitchRecord> = records.toList()

    fun last(): SwitchRecord? = records.lastOrNull()

    fun add(r: SwitchRecord) {
        records.addLast(r)
        while (records.size > max) records.removeFirst()
        log(if (r.ok) "info" else "warn", r.line())
        prune()
        save()
    }

    /** Удаляет записи старше срока; true — что-то удалено (строка `info`). */
    private fun prune(): Boolean {
        if (retentionDays == 0) return false
        val cutoff = now() - retentionDays * ServiceLog.DAY_MILLIS
        val before = records.size
        records.removeAll { it.atMillis < cutoff }
        val removed = before - records.size
        if (removed > 0) log("info", "switch journal: $removed record(s) older than $retentionDays day(s) removed (log_retention_days)")
        return removed > 0
    }

    private fun save() {
        if (retentionDays == 0) return
        try {
            file.write(JSONArray(records.map { it.toJson() }).toString())
        } catch (e: IOException) {
            log("error", "switch journal is not saved (${e.javaClass.simpleName}): the change stays in memory until the service restarts")
        }
    }

    private fun load() {
        val text = try {
            file.read()
        } catch (e: IOException) {
            log("error", "switch journal is not readable (${e.javaClass.simpleName}): starting a new one")
            return
        } ?: return
        try {
            val a = JSONArray(text)
            var skipped = 0
            for (i in 0 until a.length()) {
                try {
                    records.addLast(SwitchRecord.fromJson(a.getJSONObject(i)))
                } catch (e: JSONException) {
                    skipped++
                }
            }
            while (records.size > max) records.removeFirst()
            if (skipped > 0) log("warn", "switch journal: $skipped record(s) this version does not understand were skipped")
        } catch (e: JSONException) {
            log("error", "switch journal is damaged: starting a new one")
            records.clear()
        }
    }

    companion object {
        /** Сколько записей хранится: на несколько дней переключений; поддержке достаточно последних. */
        const val DEFAULT_MAX = 100
    }
}
