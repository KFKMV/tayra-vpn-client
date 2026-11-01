package com.tayravpn.app.platform

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException

/** Запрос мимо VPN (DirectHttp.kt): заголовки ответа, предел тела, коды отказа без адресов. */
class DirectHttpRulesTest {
    @Test
    fun headersAreLowercaseJoinedAndWithoutTheStatusLine() {
        val h = DirectHttpRules.headersOf(
            mapOf(
                null to listOf("HTTP/1.1 200 OK"),
                "Content-Type" to listOf("application/json"),
                "Set-Cookie" to listOf("a=1", "b=2"),
                "ETag" to listOf("\"x\""),
                "etag" to listOf("\"y\""),
            ),
        )
        assertEquals(mapOf("content-type" to "application/json", "set-cookie" to "a=1, b=2", "etag" to "\"x\", \"y\""), h)
    }

    @Test
    fun theBodyHasALimit() {
        assertArrayEquals(ByteArray(10) { 1 }, DirectHttpRules.readLimited(ByteArrayInputStream(ByteArray(10) { 1 }), 10))
        try {
            DirectHttpRules.readLimited(ByteArrayInputStream(ByteArray(11)), 10)
            fail("an answer over the limit is not accepted")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("larger than 10"))
        }
    }

    @Test
    fun failuresHaveCodesAndNoAddresses() {
        assertEquals(DirectHttpHost.TIMEOUT, DirectHttpRules.failure(SocketTimeoutException("timeout")).first)
        val (tlsCode, tls) = DirectHttpRules.failure(SSLHandshakeException("Connection closed by peer from app.example.org"))
        assertEquals(DirectHttpHost.UNREACHED, tlsCode)
        assertTrue(tls, tls.startsWith("TLS: SSLHandshakeException"))
        assertFalse(tls, tls.contains("example.org"))
        val (code, text) = DirectHttpRules.failure(ConnectException("failed to connect to app.example.org/192.0.2.1 (port 443): ECONNREFUSED"))
        assertEquals(DirectHttpHost.UNREACHED, code)
        assertTrue(text, text.contains("ECONNREFUSED"))
        assertFalse(text, text.contains("192.0.2.1") || text.contains("example.org"))
    }
}
