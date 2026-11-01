package com.tayravpn.app.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import com.tayravpn.app.vpn.Redact
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.ProtocolException
import java.net.SocketTimeoutException
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException

/**
 * Запасной путь API мимо VPN (pigeons/platform_api.dart, DirectHttpHostApi; docs/07-configuration.md, «API мимо VPN»):
 * запрос интерфейса, который через туннель не дошёл ни до одного адреса, повторяется через сеть телефона под туннелем —
 * лучшую сеть без VPN по мнению системы, так же, как служба `:vpn` берёт ленту (FeedFetcher, TayraVpnService.trackNetworks).
 *
 * - Сокеты в этой сети: `Network.openConnection` (DNS — тоже этой сети). Своему пакету — владельцу VPN — Android это
 *   разрешает и при включённом VPN, и при «Блокировать соединения без VPN» (VpnService: владелец может защищать сокеты);
 *   «Без интернета» и kill switch приложения свой пакет не блокируют (AppBlock.kt).
 * - Проверка TLS — системная, как у клиента Dart: доверенные центры сертификации Android и имя хоста
 *   (`network_security_config` нет: пользовательские сертификаты не доверены и там, и там). Только `https`.
 * - В журнал (logcat; интерфейс пишет итог в свой журнал) — без адреса и заголовков: там токен сессии.
 */
class DirectHttpHost(context: Context) : DirectHttpHostApi {
    private val cm: ConnectivityManager? = context.getSystemService(ConnectivityManager::class.java)
    private val main = Handler(Looper.getMainLooper())

    /** Лучшая сеть без VPN (NetworkCallback); null — система ещё не ответила или сети нет. */
    @Volatile private var network: Network? = null
    private val firstAnswer = CountDownLatch(1)
    private var callback: ConnectivityManager.NetworkCallback? = null

    init {
        track()
    }

    /** Та же заявка, что у службы: интернет и не VPN; с Android 12 — лучшая подходящая сеть. */
    private fun track() {
        val m = cm ?: run {
            Log.e(TAG, "connectivity manager is not available: requests outside the vpn are not possible")
            firstAnswer.countDown()
            return
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(n: Network) {
                network = n
                firstAnswer.countDown()
            }

            override fun onLost(n: Network) {
                if (network == n) network = null
            }

            override fun onUnavailable() {
                firstAnswer.countDown()
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                m.registerBestMatchingNetworkCallback(req, cb, main)
            } else {
                m.requestNetwork(req, cb, main)
            }
            callback = cb
        } catch (e: RuntimeException) {
            // SecurityException или TooManyRequestsException: запасного пути нет, запросы — только через туннель.
            Log.e(TAG, "the network without the vpn is not tracked: ${Redact.exception(e)}")
            firstAnswer.countDown()
        }
    }

    /** Движок Flutter закрыт (MainActivity.cleanUpFlutterEngine): отслеживание снимается. */
    fun close() {
        val cb = callback ?: return
        callback = null
        try {
            cm?.unregisterNetworkCallback(cb)
        } catch (e: IllegalArgumentException) {
            Log.w(TAG, "network callback was not registered: $e")
        }
    }

    override suspend fun send(request: DirectHttpRequest): DirectHttpResponse = withContext(Dispatchers.IO) {
        val url = try {
            URL(request.url)
        } catch (e: IOException) {
            throw FlutterError(INVALID, "the address is not a url")
        }
        if (url.protocol != "https") throw FlutterError(INVALID, "only https goes outside the vpn")
        // Сразу после запуска система могла ещё не назвать сеть: ждём её первый ответ, но не дольше NETWORK_WAIT_MS.
        if (network == null) firstAnswer.await(NETWORK_WAIT_MS, TimeUnit.MILLISECONDS)
        val n = network ?: throw FlutterError(NO_NETWORK, "no network without the vpn is known")
        val type = typeOf(n)
        val c = try {
            n.openConnection(url) as HttpURLConnection
        } catch (e: IOException) {
            throw FlutterError(UNREACHED, Redact.exception(e))
        }
        try {
            c.connectTimeout = request.timeoutMs.toInt()
            c.readTimeout = request.timeoutMs.toInt()
            c.useCaches = false
            c.instanceFollowRedirects = request.followRedirects
            try {
                c.requestMethod = request.method
            } catch (e: ProtocolException) {
                throw FlutterError(INVALID, "method ${request.method} is not supported")
            }
            for ((k, v) in request.headers) c.setRequestProperty(k, v)
            request.body?.let { body ->
                c.doOutput = true
                c.setFixedLengthStreamingMode(body.size)
                c.outputStream.use { it.write(body) }
            }
            val status = c.responseCode
            val stream = if (status >= 400) c.errorStream else c.inputStream
            val body = stream?.use { DirectHttpRules.readLimited(it, request.maxBytes) } ?: ByteArray(0)
            DirectHttpResponse(status.toLong(), DirectHttpRules.headersOf(c.headerFields), body, type)
        } catch (e: IOException) {
            val (code, message) = DirectHttpRules.failure(e)
            throw FlutterError(code, message)
        } finally {
            c.disconnect()
        }
    }

    private fun typeOf(n: Network): String {
        val caps = cm?.getNetworkCapabilities(n) ?: return "other"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
    }

    companion object {
        private const val TAG = "TayraDirect"

        /** Сколько ждать первый ответ системы о сети без VPN, мс (запрос идёт сразу после запуска приложения). */
        const val NETWORK_WAIT_MS = 2_000L

        const val NO_NETWORK = "direct_no_network"
        const val TIMEOUT = "direct_timeout"
        const val UNREACHED = "direct_unreached"
        const val INVALID = "direct_invalid"
    }
}

/** Чистые правила запроса мимо VPN — JVM-тест DirectHttpRulesTest. */
object DirectHttpRules {
    /** Заголовки ответа: имена строчными (как у пакета http Dart), повторы — через «, », строка статуса (null) — нет. */
    fun headersOf(fields: Map<String?, List<String>>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for ((k, v) in fields) {
            if (k == null) continue
            val name = k.lowercase()
            val value = v.joinToString(", ")
            out[name] = out[name]?.let { "$it, $value" } ?: value
        }
        return out
    }

    /** Тело не больше [max] байт; больше — IOException (ответ не принят, как у ленты службы). */
    fun readLimited(input: InputStream, max: Long): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > max) throw IOException("the answer is larger than $max bytes")
        }
        return out.toByteArray()
    }

    /**
     * Код и текст отказа: тайм-аут — [DirectHttpHost.TIMEOUT] (интерфейс не повторяет POST без ответа), остальное —
     * [DirectHttpHost.UNREACHED]; TLS — с пометкой «TLS:». Текст — без адресов (Redact).
     */
    fun failure(e: IOException): Pair<String, String> = when (e) {
        is SocketTimeoutException -> DirectHttpHost.TIMEOUT to "no answer in time"
        is SSLException -> DirectHttpHost.UNREACHED to "TLS: ${Redact.exception(e)}"
        else -> DirectHttpHost.UNREACHED to Redact.exception(e)
    }
}
