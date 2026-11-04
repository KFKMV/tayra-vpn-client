package com.tayravpn.app.vpn

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.SocketException

/** Те же примеры, что core/redact/redact_test.go, и общие contract/redact: правила Kotlin и Go не расходятся. */
class RedactTest {
    @Test
    fun serverParametersDoNotReachTheLog() {
        val input = "outbound/vless[ep-1]: connection to 203.0.113.7:443 via de.example.net sni www.example.com " +
            "uuid 11111111-2222-3333-4444-555555555555 key BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc " +
            "v6 [2001:db8::1]:8443 and fe80::1%wlan0 and ::1 url https://sub.example.com/sub/abcdef?x=1 " +
            "hex 0123456789abcdef0123 psk AwMDAwMDAwMDAwMDAwMDAw=="
        val out = Redact.line(input)
        for (leak in listOf("203.0.113", "example", "1111", "BwcH", "2001", "fe80", "::1", "abcdef", "0123456789", "AwMD")) {
            assertFalse("leak $leak in $out", out.contains(leak))
        }
        for (keep in listOf("outbound/vless[ep-1]", "connection to", "[ip]", "[host]", "[uuid]", "[secret]", "[url]")) {
            assertTrue("lost $keep in $out", out.contains(keep))
        }
        val plain = "tunnel started: node=de-1 endpoint=vless-reality flow=xtls-rprx-vision"
        assertEquals(plain, Redact.line(plain))
    }

    /**
     * Общие примеры (contract/redact/): redact_cases.json — копия примеров панели (VPN-system
     * internal/clientreports/testdata/redact_cases.json, источник — панель), его expected — в метках панели и
     * сверяется после [coreMarks]; redact_cases_client.json — примеры клиента со своим expected_core. Как TestLineCases
     * ядра. Рабочая папка unit-тестов Gradle — app/android/app.
     */
    @Test
    fun sharedCases() {
        for ((name, field) in listOf("redact_cases.json" to "expected", "redact_cases_client.json" to "expected_core")) {
            val file = File("../../../contract/redact/$name")
            assertTrue("no case file at ${file.absolutePath}", file.isFile)
            val cases = JSONObject(file.readText()).getJSONArray("cases")
            assertTrue(cases.length() > 0)
            for (i in 0 until cases.length()) {
                val c = cases.getJSONObject(i)
                val want = if (field == "expected") coreMarks(c.getString(field)) else c.getString(field)
                assertEquals("$name: ${c.getString("name")}", want, Redact.line(c.getString("input")))
            }
        }
    }

    /** Ожидаемое панели в метках ядра и службы: IPv6 — вместе со скобками, IPv4 и IPv6 — [ip], ключи — [secret]. */
    private fun coreMarks(s: String) =
        s.replace("[[ipv6]]", "[ip]").replace("[ipv6]", "[ip]").replace("[ipv4]", "[ip]").replace("[key]", "[secret]")

    /** Как TestLineIPv6 ядра: адрес IPv6 — целиком, со скобками, порт остаётся (строки журнала sing-box 0.1.4). */
    @Test
    fun ipv6IsReplacedWhole() {
        mapOf(
            "dial tcp [2a00:1450:4010:c0e::64]:443: connect: network is unreachable" to "dial tcp [ip]:443: connect: network is unreachable",
            "open connection to [2a02:6b8::2:242]:443 using outbound/direct[direct]" to "open connection to [ip]:443 using outbound/direct[direct]",
            "dns [::1]:53 and [fe80::1%wlan0]:853" to "dns [ip]:53 and [ip]:853",
            "to [2606:4700::6815:314d]:443 and [2a02:6b8:c02:900:0:f001:ac43:a0aa]:80" to "to [ip]:443 and [ip]:80",
            "bare 2001:db8::1d0 and ::1 and 2001:db8:: and fe80::1%wlan0 end" to "bare [ip] and [ip] and [ip] and [ip] end",
            "mapped ::ffff:192.0.2.1 and [::ffff:192.0.2.1]:443" to "mapped [ip] and [ip]:443",
            "full 2001:0db8:0000:0000:0000:ff00:0042:8329." to "full [ip].",
            "ipv4 192.0.2.1:443 stays [ip]:443" to "ipv4 [ip]:443 stays [ip]:443",
            "addr:2001:db8::1 and 2001:db8::2: refused" to "addr:[ip] and [ip]: refused",
            "time 20:13:22.942 and connect: refused, a::b:: and std::string" to "time 20:13:22.942 and connect: refused, a::b:: and std::string",
        ).forEach { (input, want) -> assertEquals(input, want, Redact.line(input)) }
    }

    @Test
    fun exceptionKeepsTheErrnoAndHidesTheAddress() {
        assertEquals(
            "SocketException: Binding socket to network 101 failed: EPERM (Operation not permitted)",
            Redact.exception(SocketException("Binding socket to network 101 failed: EPERM (Operation not permitted)")),
        )
        assertEquals(
            "SocketException: failed to connect to [host]/[ip] (port 443) after 20000ms: connect failed: ENONET (Machine is not on the network)",
            Redact.exception(SocketException(
                "failed to connect to sub.example.org/192.0.2.1 (port 443) after 20000ms: connect failed: ENONET (Machine is not on the network)",
            )),
        )
        assertEquals("SocketException", Redact.exception(SocketException()))
    }
}
