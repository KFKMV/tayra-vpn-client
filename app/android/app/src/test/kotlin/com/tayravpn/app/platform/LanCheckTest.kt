package com.tayravpn.app.platform

import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LanCheckTest {
    private val loopback = InetAddress.getByName("127.0.0.1")

    @Test
    fun gatewayIsTheFirstPrivateIpv4OfTheDefaultRoutes() {
        val gws = listOf(
            null,
            InetAddress.getByName("fe80::1"),
            InetAddress.getByName("203.0.113.1"),
            InetAddress.getByName("192.168.1.1"),
            InetAddress.getByName("10.0.0.1"),
        )
        assertEquals(InetAddress.getByName("192.168.1.1"), LanCheck.gateway(gws))
        assertNull(LanCheck.gateway(listOf(InetAddress.getByName("203.0.113.1"), null)))
        assertNull(LanCheck.gateway(emptyList()))
        for (a in listOf("10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.0.1", "169.254.1.1", "100.64.0.1", "100.127.0.1")) {
            assertTrue(a, LanCheck.isPrivate4(InetAddress.getByName(a) as java.net.Inet4Address))
        }
        for (a in listOf("172.32.0.1", "100.128.0.1", "100.63.0.1", "8.8.8.8")) {
            assertEquals(a, false, LanCheck.isPrivate4(InetAddress.getByName(a) as java.net.Inet4Address))
        }
    }

    @Test
    fun answeredOnlyWhenTheGatewaySendsData() {
        ServerSocket(0, 1, loopback).use { server ->
            val served = CountDownLatch(1)
            thread {
                server.accept().use { c ->
                    c.getInputStream().read()
                    c.getOutputStream().write("HTTP/1.0 200 OK\r\n\r\n".toByteArray())
                }
                served.countDown()
            }
            val (outcome, lines) = LanCheck.probe(loopback, listOf(server.localPort), 2000)
            assertEquals(LanCheck.ANSWERED, outcome)
            assertEquals(listOf("${server.localPort} answered"), lines)
            assertTrue(served.await(2, TimeUnit.SECONDS))
        }
    }

    @Test
    fun connectedButClosedIsNoAnswer() {
        // Так ведёт себя TUN ядра, когда нода отклонила соединение: рукопожатие есть, ответа нет.
        ServerSocket(0, 1, loopback).use { server ->
            thread { server.accept().close() }
            val (outcome, lines) = LanCheck.probe(loopback, listOf(server.localPort), 2000)
            assertEquals(LanCheck.NO_ANSWER, outcome)
            assertTrue(lines.single(), lines.single().startsWith("${server.localPort} closed after connect"))
        }
    }

    @Test
    fun silentAfterConnectAndRefusedAreNoAnswer() {
        val closedPort = ServerSocket(0, 1, loopback).use { it.localPort }
        ServerSocket(0, 1, loopback).use { silent ->
            val (outcome, lines) = LanCheck.probe(loopback, listOf(closedPort, silent.localPort), 300)
            assertEquals(LanCheck.NO_ANSWER, outcome)
            assertEquals(listOf("$closedPort refused", "${silent.localPort} no reply after connect"), lines)
        }
    }

    @Test
    fun portsAndTimeoutAreChecked() {
        for ((ports, timeout) in listOf(emptyList<Int>() to 100, listOf(0) to 100, listOf(80) to 0, listOf(80) to 10_001)) {
            try {
                LanCheck.probe(loopback, ports, timeout)
                throw AssertionError("$ports $timeout accepted")
            } catch (e: IllegalArgumentException) {
                // ожидаемо
            }
        }
    }

    @Test
    fun connectFailureByErrnoWithoutTheAddress() {
        assertEquals("refused", LanCheck.connectFailure("failed to connect to /192.168.1.1 (port 80): ECONNREFUSED (Connection refused)"))
        assertEquals("unreachable", LanCheck.connectFailure("connect failed: ENETUNREACH (Network is unreachable)"))
        assertEquals("failed (ConnectException)", LanCheck.connectFailure(null))
    }
}
