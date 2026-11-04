package com.tayravpn.app.vpn

/**
 * Очистка текста для журнала службы (правила проекта, «Безопасность и приватность»): те же правила и метки, что у
 * redact.Line ядра (core/redact/redact.go) — адреса IPv4 и IPv6, URL, имена хостов, UUID, ключи и пароли заменяются
 * метками «[ip]», «[url]», «[host]», «[email]», «[uuid]», «[secret]». Через неё проходят сообщения исключений, которые служба
 * пишет в журнал: в тексте IOException бывает адрес («failed to connect to sub.example.org/192.0.2.1»), а причина
 * (EPERM, ENONET, ECONNREFUSED) нужна поддержке. Перед выгрузкой интерфейс чистит журнал ещё раз (redact.dart).
 *
 * Правила меняются вместе с core/redact и redact.dart: общие примеры — contract/redact/redact_cases.json (их читают
 * RedactTest.kt, redact_test.go и redact_test.dart).
 */
object Redact {
    private val uuid = Regex("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b")

    // URL целиком: в пути и запросе бывают токены (адрес ленты /sub/<токен>).
    private val url = Regex("(?i)\\b[a-z][a-z0-9+.-]*://[^\\s\"'<>]+")
    private val ipv4 = Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b")

    // Кандидат в адрес IPv6 (как ipv6Candidate ядра): hex, двоеточия и точки, зона после «%», в скобках или без; адрес
    // ли это, решает ipv6Literal. Прежнее выражение обрывалось на «::» в середине адреса и оставляло хвост
    // («[ip]ac43:a0aa]:443»).
    private val ipv6Candidate = Regex(
        "(?i)\\[[0-9a-f:.]*:[0-9a-f:.]*(?:%[0-9a-z_.-]+)?\\]|[0-9a-f:.]*:[0-9a-f:.]*(?:%[0-9a-z_.-]+)?",
    )

    // Имя хоста (группа 1, как hostRe ядра): метки через точку — буквы любого алфавита, цифры, «_», дефис не по краям — и
    // последняя метка из букв или punycode, в любом регистре; затем не буква, не цифра и не «_» или конец текста.
    private const val HOST_LABEL = "[\\p{L}\\p{N}_](?:[\\p{L}\\p{N}_-]{0,61}[\\p{L}\\p{N}_])?"
    private val host = Regex("(?i)((?:$HOST_LABEL\\.)+(?:xn--[a-z0-9-]{1,59}|\\p{L}{2,63}))(?:[^\\p{L}\\p{N}_]|$)")

    // Почта (как у панели и ядра).
    private val email = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,}")

    // Кандидат в ключ или пароль: base64 (стандартный и URL) или hex от 16 знаков; заменяется, только если похож на
    // случайный (как randomLooking ядра).
    private val secret = Regex("[A-Za-z0-9+/_-]{16,}={0,2}")

    // Имя класса исключения или ошибки из одних букв (UnknownHostException, OutOfMemoryError) — не секрет (как
    // errorClassName ядра): иначе в стеке «java.net.UnknownHostException» становилось «[host].[secret]».
    private val errorClassName = Regex("^[A-Za-z]+(?:Exception|Error)$")

    // Путь из коротких частей строчными («/data/user/0/com») — не секрет (как pathLike ядра).
    private val pathLike = Regex("^/?[a-z0-9_-]{1,24}(?:/[a-z0-9_-]{1,24})+/?$")

    /** Строка без адресов, имён хостов, UUID и секретов (порядок правил — как у redact.Line). */
    fun line(input: String): String {
        var s = uuid.replace(input, "[uuid]")
        s = url.replace(s, "[url]")
        s = email.replace(s, "[email]")
        s = secret.replace(s) { m ->
            val v = m.value
            if (randomLooking(v) && !errorClassName.matches(v) && !pathLike.matches(v)) "[secret]" else v
        }
        s = ipv6(s)
        s = ipv4.replace(s, "[ip]")
        return hosts(s)
    }

    /**
     * Адреса IPv6 — меткой «[ip]» целиком (как ipv6 ядра): в скобках — со скобками, порт остаётся
     * («[2001:db8::1]:443» → «[ip]:443»). Без скобок у кандидата отбрасываются точки в конце и одиночное двоеточие в
     * начале или в конце; «::» без скобок и кандидат, приклеенный к слову («std::string»), — не адрес.
     */
    private fun ipv6(s: String): String {
        val b = StringBuilder()
        var last = 0
        for (m in ipv6Candidate.findAll(s)) {
            var start = m.range.first
            var end = m.range.last + 1
            if (s[start] != '[') {
                while (end > start && s[end - 1] == '.') end--
                if (end - start > 1 && s[end - 1] == ':' && s[end - 2] != ':') end--
                if (end - start > 1 && s[start] == ':' && s[start + 1] != ':') start++
                if (s.substring(start, end) == "::" || start > 0 && wordChar(s[start - 1]) ||
                    end < s.length && wordChar(s[end])
                ) {
                    continue
                }
            }
            if (!ipv6Literal(s.substring(start, end).removePrefix("[").removeSuffix("]").substringBefore('%'))) continue
            b.append(s, last, start).append("[ip]")
            last = end
        }
        if (last == 0) return s
        return b.append(s, last, s.length).toString()
    }

    private fun wordChar(c: Char) = c == '_' || c in '0'..'9' || c in 'a'..'z' || c in 'A'..'Z'

    /** Запись адреса IPv6 (RFC 4291: восемь групп, «::» не больше одного раза, IPv4 в конце); без обращения к DNS. */
    private fun ipv6Literal(a: String): Boolean {
        if (a.isEmpty() || a.indexOf("::") != a.lastIndexOf("::")) return false
        val halves = a.split("::")
        val parts = halves.flatMap { h -> if (h.isEmpty()) emptyList() else h.split(':') }
        var groups = 0
        for ((i, p) in parts.withIndex()) {
            if (i == parts.lastIndex && p.contains('.')) {
                val octets = p.split('.')
                val octet = { o: String -> o.length in 1..3 && o.all { it in '0'..'9' } && o.toInt() <= 255 }
                if (octets.size != 4 || !octets.all(octet)) return false
                groups += 2
                continue
            }
            if (p.isEmpty() || p.length > 4 || !p.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
            groups++
        }
        return if (halves.size == 2) groups <= 7 else groups == 8
    }

    /**
     * Исключение для журнала: вид и очищенное сообщение — «SocketException: Binding socket to network 101 failed: EPERM
     * (Operation not permitted)». Сообщения нет — только вид.
     */
    fun exception(e: Throwable): String {
        val m = e.message?.takeIf { it.isNotBlank() } ?: return e.javaClass.simpleName
        return "${e.javaClass.simpleName}: ${line(m)}"
    }

    private fun randomLooking(s: String): Boolean {
        var digit = false
        var upper = false
        var lower = false
        for (c in s) {
            when (c) {
                in '0'..'9' -> digit = true
                in 'A'..'Z' -> upper = true
                in 'a'..'z' -> lower = true
                '=' -> return true
            }
        }
        return digit || upper && lower
    }

    /**
     * Имена хостов — меткой «[host]». Политика одна у панели (VPN-system internal/clientreports, keepHost), ядра (hosts в
     * core/redact) и выгрузки журнала (redact.dart); общие примеры — contract/redact/redact_cases.json (копия примеров
     * панели). Имя — метки через точку (буквы любого алфавита, цифры, «_», дефис) с последней меткой из букв или
     * punycode, в любом регистре: DNS регистр не различает. Остаётся только то, что узнаётся по виду строки
     * ([keepHost]). Прежнее правило «последняя часть похожа на имя типа» оставляло «edge.example.CoM» (аудит 03.11.2026).
     */
    private fun hosts(s: String): String {
        val matches = host.findAll(s).toList()
        if (matches.isEmpty()) return s
        val code = codeRefs.flatMap { re -> re.findAll(s).map { it.groups[1]!!.range.first to it.range.last + 1 }.toList() }
        val b = StringBuilder()
        var last = 0
        for (m in matches) {
            val g = m.groups[1]!!.range
            val i = g.first
            val j = g.last + 1
            if (keepHost(s, i, j, code)) continue
            b.append(s, last, i).append("[host]")
            last = j
        }
        if (last == 0) return s
        return b.append(s, last, s.length).toString()
    }

    /** Имя функции в трассировке Go: путь пакета, (*Тип). и метод (с замыканиями .func1 и параметрами [...]). */
    private const val GO_FUNC = "(?:[\\w.~-]+/)*[\\w.~-]+?\\.(?:\\(\\*?[\\w.\\[\\], ]+\\)\\.)?[\\w.\\[\\]{},$-]+"

    /** Места текста, где имена через точку — код, а не хосты (как у панели и ядра): от начала группы 1 до конца. */
    private val codeRefs = listOf(
        // Трассировка Java/Kotlin: at <класс.метод>(<файл>:<строка>), «Unknown Source», «Native Method», «SourceFile».
        Regex(
            "(?m)(?:^|[ \\t])at ([\\w$./<>-]+\\((?:[\\w$.-]+\\.(?:java|kt|kts|scala|groovy)(?::\\d+)?|" +
                "Unknown Source(?::\\d+)?|Native Method|SourceFile(?::\\d+)?)\\))",
        ),
        // Трассировка Go: функция с аргументами во всю строку.
        Regex("(?m)^[ \\t]*($GO_FUNC\\((?:(?:0x|\\{|\\.\\.\\.)[^()\\n]*)?\\))[ \\t]*$"),
        // Трассировка Go: где запущена горутина.
        Regex("(?m)^[ \\t]*created by ($GO_FUNC(?:[ \\t]+in goroutine [0-9]+)?)[ \\t]*$"),
        // Путь к файлу: «/», «~/», «./», «../» или «C:\» в начале (не «//» — это адрес без схемы).
        Regex("(?:^|[\\s\"'(=\\[,])((?:~|\\.{1,2})?/[\\w.@+~\\\\:-][\\w.@+~/\\\\:-]*|[A-Za-z]:\\\\[\\w.@+~/\\\\:-]*)"),
    )

    /** Имя исключения или ошибки: пакет строчными, тип с окончанием Exception или Error — зон DNS с ними нет. */
    private val throwable = Regex("^(?:[a-z][a-z0-9_]*\\.)+(?:[A-Z][\\w$]*)?(?:Exception|Error)$")

    /** Разделяемая библиотека (libbox.so): .so — и зона Сомали, поэтому только с lib в начале. */
    private val sharedLib = Regex("(?i)^lib[\\w+-]*\\.so$")

    /** Последняя часть имени файла (как FileExtensions панели); .so и .zip — настоящие зоны DNS, их здесь нет. */
    private val fileExtensions = setOf(
        "apk", "conf", "dart", "dat", "db", "go", "gz", "java", "js", "json", "kt", "kts", "log", "toml", "txt", "xml",
        "yaml", "yml",
    )

    /** Не хост: внутри места кода, поле настроек после индекса, библиотека, имя исключения или файл. */
    private fun keepHost(s: String, i: Int, j: Int, code: List<Pair<Int, Int>>): Boolean {
        if (code.any { (a, b) -> a <= i && j <= b } || afterIndex(s, i) || sharedLib.matches(s.substring(i, j))) return true
        // Вложенный тип (Foo$BarException) — имя до конца идентификатора.
        var k = j
        while (k < s.length && (wordChar(s[k]) || s[k] == '$')) k++
        if (throwable.matches(s.substring(i, k))) return true
        val name = s.substring(i, j).lowercase()
        return name.substring(name.lastIndexOf('.') + 1) in fileExtensions
    }

    /** Имя сразу после индекса «[<цифры>].»: путь в настройках (outbounds[0].tls.server_name). */
    private fun afterIndex(s: String, i: Int): Boolean {
        if (i < 4 || s[i - 1] != '.' || s[i - 2] != ']') return false
        var k = i - 3
        while (k >= 0 && s[k] in '0'..'9') k--
        return k >= 0 && k < i - 3 && s[k] == '['
    }
}
