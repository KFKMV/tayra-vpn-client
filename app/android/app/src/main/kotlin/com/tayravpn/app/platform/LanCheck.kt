package com.tayravpn.app.platform

import java.io.IOException
import java.net.ConnectException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

// Проверка локальной сети («Проверка подключения», пункт «Локальная сеть»; docs/07): выбор шлюза и подключение к нему
// обычным сокетом. Без Android API — проверяется тестами на JVM (src/test, LanCheckTest, с настоящими сокетами на
// 127.0.0.1). Адрес шлюза никуда не пишется: в итогах — только порт и вид исхода.

object LanCheck {
    const val ANSWERED = "answered"
    const val NO_ANSWER = "no_answer"
    const val NO_LAN = "no_lan"
    const val NO_GATEWAY = "no_gateway"

    /** Самый долгий срок ожидания на порт: проверка идёт по кнопке, дольше 10 с на порт пользователь не ждёт. */
    const val MAX_TIMEOUT_MS = 10_000

    /**
     * Шлюз локальной сети: первый шлюз маршрутов по умолчанию ([gateways] — `RouteInfo.gateway` у `isDefaultRoute`), если
     * это частный адрес IPv4 (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10). Только такие ведут в локальную сеть, и
     * только их «Доступ к локальной сети без VPN» выводит мимо туннеля (`tun_exclude` ленты). Нет такого — null.
     */
    fun gateway(gateways: List<InetAddress?>): Inet4Address? =
        gateways.filterIsInstance<Inet4Address>().firstOrNull { isPrivate4(it) }

    fun isPrivate4(a: Inet4Address): Boolean {
        val b = a.address
        val cgnat = (b[0].toInt() and 0xff) == 100 && (b[1].toInt() and 0xc0) == 64
        return a.isSiteLocalAddress || a.isLinkLocalAddress || cgnat
    }

    /**
     * Порты [ports] по очереди, пока один не ответит: итог (`answered` или `no_answer`) и строки по портам для журнала.
     * [socket] — обычный сокет без привязки к сети: соединение идёт так, как у любого приложения в VPN.
     */
    fun probe(address: InetAddress, ports: List<Int>, timeoutMs: Int, socket: () -> Socket = ::Socket): Pair<String, List<String>> {
        require(ports.isNotEmpty() && ports.all { it in 1..65535 }) { "lan probe: ports must be 1..65535" }
        require(timeoutMs in 1..MAX_TIMEOUT_MS) { "lan probe: timeout must be 1..$MAX_TIMEOUT_MS ms" }
        val lines = mutableListOf<String>()
        for (port in ports) {
            val r = port(address, port, timeoutMs, socket)
            lines += "$port $r"
            if (r == ANSWERED) return ANSWERED to lines
        }
        return NO_ANSWER to lines
    }

    /**
     * Один порт: подключение не дольше [timeoutMs], затем `HEAD / HTTP/1.0` и первый байт ответа не дольше [timeoutMs].
     * Дошло, только если пришёл байт: TUN ядра сам завершает рукопожатие TCP и закрывает соединение, когда нода его
     * отклонила (`closed after connect`). Текст исключения не пишется — в нём адрес; errno — по коду из текста.
     */
    private fun port(address: InetAddress, port: Int, timeoutMs: Int, socket: () -> Socket): String = try {
        socket().use { s ->
            try {
                s.connect(InetSocketAddress(address, port), timeoutMs)
            } catch (e: SocketTimeoutException) {
                return@use "timeout"
            } catch (e: ConnectException) {
                return@use connectFailure(e.message)
            }
            s.soTimeout = timeoutMs
            try {
                s.getOutputStream().apply {
                    write("HEAD / HTTP/1.0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    flush()
                }
                if (s.getInputStream().read() >= 0) ANSWERED else "closed after connect"
            } catch (e: SocketTimeoutException) {
                "no reply after connect"
            } catch (e: IOException) {
                "closed after connect (${e.javaClass.simpleName})"
            }
        }
    } catch (e: IOException) {
        "failed (${e.javaClass.simpleName})"
    }

    /** Отказ подключения по errno в тексте ConnectException (сам текст с адресом не пишется). */
    fun connectFailure(message: String?): String {
        val m = message.orEmpty()
        return when {
            "ECONNREFUSED" in m || "Connection refused" in m -> "refused"
            "ENETUNREACH" in m || "EHOSTUNREACH" in m || "unreachable" in m -> "unreachable"
            else -> "failed (ConnectException)"
        }
    }
}
