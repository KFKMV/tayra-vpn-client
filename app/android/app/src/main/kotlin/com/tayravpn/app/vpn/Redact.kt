package com.tayravpn.app.vpn

/**
 * Очистка текста для журнала службы (правила проекта, «Безопасность и приватность»): те же правила и метки, что у
 * redact.Line ядра (core/redact/redact.go) — адреса IPv4 и IPv6, URL, имена хостов, UUID, ключи и пароли заменяются
 * метками «[ip]», «[url]», «[host]», «[uuid]», «[secret]». Через неё проходят сообщения исключений, которые служба
 * пишет в журнал: в тексте IOException бывает адрес («failed to connect to sub.example.org/192.0.2.1»), а причина
 * (EPERM, ENONET, ECONNREFUSED) нужна поддержке. Перед выгрузкой интерфейс чистит журнал ещё раз (redact.dart).
 *
 * Правила меняются вместе с core/redact (тесты — RedactTest.kt на тех же примерах, что redact_test.go).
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
    private val host = Regex("(?i)\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}\\b")

    // Кандидат в ключ или пароль: base64 (стандартный и URL) или hex от 16 знаков; заменяется, только если похож на
    // случайный (как randomLooking ядра).
    private val secret = Regex("[A-Za-z0-9+/_-]{16,}={0,2}")

    /** Строка без адресов, имён хостов, UUID и секретов (порядок правил — как у redact.Line). */
    fun line(input: String): String {
        var s = uuid.replace(input, "[uuid]")
        s = url.replace(s, "[url]")
        s = secret.replace(s) { m -> if (randomLooking(m.value)) "[secret]" else m.value }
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

    /** Имена хостов — меткой, кроме имён типов и вызовов («*proxyman.InboundConfig», «conf.Build(», «java.io.IOException»). */
    private fun hosts(s: String): String {
        val b = StringBuilder()
        var last = 0
        for (m in host.findAll(s)) {
            if (codeName(s, m.range.first, m.range.last + 1)) continue
            b.append(s, last, m.range.first).append("[host]")
            last = m.range.last + 1
        }
        if (last == 0) return s
        return b.append(s, last, s.length).toString()
    }

    private fun codeName(s: String, start: Int, end: Int): Boolean {
        if (start > 0 && s[start - 1] == '*') return true
        if (end < s.length && s[end] == '(') return true
        val name = s.substring(start, end)
        return typeName(name.substring(name.lastIndexOf('.') + 1))
    }

    /** Последняя часть похожа на имя типа, а не на зону (как typeName ядра). */
    private fun typeName(tld: String): Boolean {
        if (tld.length < 2 || tld[0] !in 'A'..'Z') return false
        var lower = false
        var upper = false
        for (i in 1 until tld.length) {
            when (tld[i]) {
                in 'a'..'z' -> lower = true
                in 'A'..'Z' -> upper = true
            }
        }
        return lower && (upper || tld.length >= 5)
    }
}
