package com.tayravpn.app.bridge

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.util.Log
import com.tayravpn.app.vpn.TayraVpnService
import com.tayravpn.app.vpn.VpnIpc
import com.tayravpn.app.vpn.VpnState
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Сторона процесса интерфейса: привязка к TayraVpnService (:vpn) через Messenger и перевод сообщений службы в типы
 * моста Pigeon (состояние с подбором «Авто», лента, журнал переключений). Служба недоступна — serviceBound = false,
 * интерфейс так и пишет.
 */
class VpnServiceClient(
    private val context: Context,
    private val onStatus: (VpnStatus) -> Unit,
    private val onFeed: (FeedState) -> Unit,
) {
    private var service: Messenger? = null
    private var bound = false
    private val main = Handler(Looper.getMainLooper())
    private val incoming = Messenger(Handler(Looper.getMainLooper()) { msg -> onMessage(msg); true })

    /**
     * Сообщения до привязки: привязка асинхронна, а интерфейс при запуске сразу передаёт источник ленты. Уходят по
     * порядку сразу после MSG_REGISTER; привязка не удалась — запросы с ответом получают отказ, строка в журнале.
     */
    private val queued = mutableListOf<Message>()

    /** Запросы, ждущие ответа службы: номер запроса (arg1) → ответ. Только главный поток. */
    private val pending = mutableMapOf<Int, (Result<Message>) -> Unit>()
    private var nextRequest = 1

    var status: VpnStatus = statusOf(VpnState.Disconnected, null, serviceBound = false)
        private set

    /** Последняя лента, которую сообщила служба (пока не сообщила — ленты нет). */
    var feed: FeedState = FeedState(fromCache = false, viaReserve = false)
        private set

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val m = Messenger(binder)
            service = m
            Log.i(TAG, "vpn service bound")
            send(VpnIpc.MSG_REGISTER)
            val waiting = queued.toList()
            queued.clear()
            if (waiting.isNotEmpty()) Log.i(TAG, "${waiting.size} message(s) sent after binding")
            for (msg in waiting) {
                if (!deliver(m, msg)) {
                    pending.remove(msg.arg1)?.invoke(Result.failure(FlutterError(SERVICE_UNAVAILABLE, "vpn service did not accept a queued request")))
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            // Процесс :vpn упал; система привяжет заново, когда он поднимется.
            service = null
            Log.w(TAG, "vpn service disconnected (process :vpn died)")
            failPending("vpn service disconnected")
            update(status.copy(serviceBound = false))
        }

        override fun onBindingDied(name: ComponentName?) {
            Log.w(TAG, "vpn service binding died, binding again")
            unbind()
            bind()
        }

        override fun onNullBinding(name: ComponentName?) {
            Log.e(TAG, "vpn service returned no binder for the control action")
            update(status.copy(serviceBound = false))
        }
    }

    fun bind() {
        if (bound) return
        val intent = Intent(context, TayraVpnService::class.java).setAction(VpnIpc.ACTION_BIND_CONTROL)
        bound = context.bindService(intent, connection, Context.BIND_AUTO_CREATE)
        if (!bound) {
            Log.e(TAG, "bindService to the vpn service failed")
            update(status.copy(serviceBound = false))
            return
        }
        // Привязка не пришла за BIND_WAIT_MS — процесс :vpn, скорее всего, падает при запуске: причина — в журнале
        // службы (ServiceLog, выгрузка журнала в поддержку), здесь — строка, что связи нет.
        main.postDelayed({
            if (bound && service == null) Log.e(TAG, "vpn service is not bound ${BIND_WAIT_MS / 1000} s after bindService: see the service log")
        }, BIND_WAIT_MS)
    }

    fun unbind() {
        if (!bound) return
        service?.let { send(VpnIpc.MSG_UNREGISTER) }
        context.unbindService(connection)
        bound = false
        service = null
        failPending("vpn service unbound")
    }

    /**
     * Команда службе; служба недоступна (не привязана и привязка не идёт, или процесс :vpn не принял сообщение) —
     * FlutterError с кодом vpn_service_unavailable (docs/05-errors.md).
     */
    fun command(what: Int, payload: Bundle? = null) {
        if (!send(what, payload)) throw FlutterError(SERVICE_UNAVAILABLE, "vpn service did not accept the command")
    }

    fun setFeedSource(source: FeedSource) = command(VpnIpc.MSG_SET_SOURCE, VpnIpc.sourceData(sourceJson(source)))

    /**
     * Настройки службы (PowerPolicy.kt, ServiceSettings) — тем же JSON, что служба хранит у себя. Срок журнала вне
     * вариантов — IllegalArgumentException (интерфейс шлёт только варианты своей настройки, local_settings.dart).
     */
    fun setServiceSettings(settings: ServiceSettings) = command(
        VpnIpc.MSG_SET_SETTINGS,
        VpnIpc.settingsData(
            com.tayravpn.app.vpn.ServiceSettings(
                settings.checksWhileAsleep, settings.logRetentionDays.toInt(), settings.blockNotice, settings.blockChecks,
                settings.alwaysOnPause, settings.connectOnBoot,
            ).toJson().toString(),
        ),
    )

    /** Постоянная VPN и блокировка без VPN от службы; Android не ответил — FlutterError vpn_service_unavailable. */
    fun leakProtection(done: (Result<LeakProtection>) -> Unit) = request(VpnIpc.MSG_LEAK_STATE, null) { r ->
        done(r.mapCatching { m ->
            val json = m.data.getString(VpnIpc.KEY_LEAK)
                ?: throw FlutterError(SERVICE_UNAVAILABLE, "android did not tell the always-on vpn state (see the service log)")
            try {
                val o = JSONObject(json)
                LeakProtection(alwaysOn = o.getBoolean("always_on"), lockdown = o.getBoolean("lockdown"))
            } catch (e: JSONException) {
                throw FlutterError(SERVICE_UNAVAILABLE, "vpn service sent a leak protection state this version does not understand")
            }
        })
    }

    /**
     * VPN-движки сборки от службы (раздел «О приложении»). Ядро не загрузилось — FlutterError core_unavailable; служба
     * не отвечает — vpn_service_unavailable.
     */
    fun engines(done: (Result<List<VpnEngine>>) -> Unit) = request(VpnIpc.MSG_ENGINES, null) { r ->
        done(r.mapCatching { m ->
            val json = m.data.getString(VpnIpc.KEY_ENGINES)
                ?: throw FlutterError(CORE_UNAVAILABLE, "tayra-core is not loaded in the vpn service (see the service log)")
            try {
                enginesOf(JSONArray(json))
            } catch (e: JSONException) {
                throw FlutterError(SERVICE_UNAVAILABLE, "vpn service sent engines this version does not understand")
            }
        })
    }

    /** Запрос с ответом (arg1 — номер); ответ — в [done] на главном потоке. */
    private fun request(what: Int, payload: Bundle?, done: (Result<Message>) -> Unit) {
        val id = nextRequest++
        pending[id] = done
        if (!send(what, payload, arg1 = id)) {
            pending.remove(id)
            done(Result.failure(FlutterError(SERVICE_UNAVAILABLE, "vpn service did not accept request $what")))
        }
    }

    /** Лента службы после запроса (отказ запроса — в FeedState.errorCode). */
    fun refreshFeed(done: (Result<FeedState>) -> Unit) = request(VpnIpc.MSG_REFRESH_FEED, null) { r ->
        done(r.mapCatching { feedOf(it) ?: throw FlutterError(SERVICE_UNAVAILABLE, "vpn service sent a feed this version does not understand") })
    }

    /** Лента от интерфейса службе (служба свою не получила); ответ — лента службы после неё (отказ — в errorCode). */
    fun handFeed(body: ByteArray, etag: String?, done: (Result<FeedState>) -> Unit) =
        request(VpnIpc.MSG_HAND_FEED, VpnIpc.handFeedData(body, etag)) { r ->
            done(r.mapCatching { feedOf(it) ?: throw FlutterError(SERVICE_UNAVAILABLE, "vpn service sent a feed this version does not understand") })
        }

    /**
     * Журнал службы и ядра у самой службы (VpnIpc.MSG_SERVICE_LOG): при «Не хранить» он только в её памяти. Ответ не
     * разжимается — FlutterError с кодом service_log_unreadable.
     */
    fun serviceLog(done: (Result<List<String>>) -> Unit) = request(VpnIpc.MSG_SERVICE_LOG, null) { r ->
        done(r.mapCatching { m ->
            val gz = m.data.getByteArray(VpnIpc.KEY_LOG_GZ)
                ?: throw FlutterError("service_log_unreadable", "vpn service sent a service log without lines")
            try {
                VpnIpc.gunzipLines(gz)
            } catch (e: java.io.IOException) {
                throw FlutterError("service_log_unreadable", "vpn service sent a service log this version does not understand")
            }
        })
    }

    fun switchLog(done: (Result<List<VpnSwitch>>) -> Unit) = request(VpnIpc.MSG_SWITCH_LOG, null) { r ->
        done(r.mapCatching { m ->
            try {
                switchesOf(JSONArray(m.data.getString(VpnIpc.KEY_LOG) ?: "[]"))
            } catch (e: JSONException) {
                throw FlutterError(SERVICE_UNAVAILABLE, "vpn service sent a switch log this version does not understand")
            }
        })
    }

    /** Итоги проверок блокировки, ждущие отчёта (служба удаляет их только после [ackBlockReports]). */
    fun blockReports(done: (Result<List<VpnBlockReport>>) -> Unit) = request(VpnIpc.MSG_BLOCK_REPORTS, null) { r ->
        done(r.mapCatching { m ->
            try {
                blockReportsOf(JSONArray(m.data.getString(VpnIpc.KEY_REPORTS) ?: "[]"))
            } catch (e: JSONException) {
                throw FlutterError(SERVICE_UNAVAILABLE, "vpn service sent block reports this version does not understand")
            }
        })
    }

    /** Итоги поставлены в очередь отчётов интерфейса: служба их удаляет. */
    fun ackBlockReports(ids: List<String>) = command(VpnIpc.MSG_ACK_BLOCK_REPORTS, VpnIpc.ackBlockReportsData(JSONArray(ids).toString()))

    /**
     * Открытый ключ WireGuard/AmneziaWG устройства от службы ([rotate] — новая пара). Ответ — в [done] на главном
     * потоке: ключ или FlutterError с кодом (vpn_service_unavailable, wg_key_store_failed).
     */
    fun wgPublicKey(rotate: Boolean, done: (Result<String>) -> Unit) = request(VpnIpc.MSG_WG_KEY, VpnIpc.wgKeyRequest(rotate)) { r ->
        done(r.mapCatching { m ->
            m.data.getString(VpnIpc.KEY_PUBLIC_KEY)
                ?: throw FlutterError(m.data.getString(VpnIpc.KEY_ERROR) ?: SERVICE_UNAVAILABLE, "vpn service did not give the wireguard key")
        })
    }

    private fun failPending(why: String) {
        queued.clear()
        if (pending.isEmpty()) return
        Log.w(TAG, "${pending.size} request(s) to the vpn service failed: $why")
        val waiting = pending.values.toList()
        pending.clear()
        for (cb in waiting) cb(Result.failure(FlutterError(SERVICE_UNAVAILABLE, why)))
    }

    /** Сообщение службе; привязка ещё идёт — в очередь до неё. false — служба недоступна. */
    private fun send(what: Int, payload: Bundle? = null, arg1: Int = 0): Boolean {
        val msg = Message.obtain(null, what)
        msg.replyTo = incoming
        msg.arg1 = arg1
        if (payload != null) msg.data = payload
        val m = service
        if (m == null) {
            if (!bound) return false
            queued += msg
            return true
        }
        return deliver(m, msg)
    }

    private fun deliver(m: Messenger, msg: Message): Boolean = try {
        m.send(msg)
        true
    } catch (e: RemoteException) {
        Log.w(TAG, "message ${msg.what} not delivered to the vpn service: $e")
        false
    }

    private fun feedOf(msg: Message): FeedState? = try {
        feedStateOf(msg.data.getByteArray(VpnIpc.KEY_FEED), JSONObject(msg.data.getString(VpnIpc.KEY_FEED_META) ?: "{}"))
    } catch (e: JSONException) {
        Log.e(TAG, "vpn service sent feed details this version does not understand")
        null
    }

    private fun onMessage(msg: Message) {
        when (msg.what) {
            VpnIpc.MSG_WG_KEY_REPLY, VpnIpc.MSG_SWITCH_LOG_REPLY, VpnIpc.MSG_LEAK_STATE_REPLY, VpnIpc.MSG_BLOCK_REPORTS_REPLY,
            VpnIpc.MSG_SERVICE_LOG_REPLY, VpnIpc.MSG_ENGINES_REPLY -> reply(msg)
            VpnIpc.MSG_FEED -> {
                val f = feedOf(msg) ?: return
                feed = f
                if (msg.arg1 != 0) reply(msg)
                onFeed(f)
            }
            VpnIpc.MSG_STATE -> {
                val state = VpnIpc.parseState(msg.data)
                if (state == null) {
                    Log.e(TAG, "vpn service sent a state this version does not understand: ${msg.data.keySet()}")
                    return
                }
                val view = try {
                    msg.data.getString(VpnIpc.KEY_VIEW)?.let { JSONObject(it) }
                } catch (e: JSONException) {
                    Log.e(TAG, "vpn service sent auto details this version does not understand: shown without them")
                    null
                }
                update(statusOf(state, view, serviceBound = true))
            }
            else -> Log.w(TAG, "unknown message ${msg.what} from the vpn service ignored")
        }
    }

    private fun reply(msg: Message) {
        val cb = pending.remove(msg.arg1)
        if (cb == null) {
            Log.w(TAG, "reply ${msg.what}/${msg.arg1} without a pending request ignored")
            return
        }
        // Message переиспользуется после обработки: ответ копируется.
        cb(Result.success(Message.obtain(msg)))
    }

    private fun update(s: VpnStatus) {
        status = s
        onStatus(s)
    }

    companion object {
        private const val TAG = "TayraVpnClient"
        const val SERVICE_UNAVAILABLE = "vpn_service_unavailable"
        const val CORE_UNAVAILABLE = "core_unavailable"
        private const val BIND_WAIT_MS = 10_000L
    }
}
