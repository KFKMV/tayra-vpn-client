package com.tayravpn.app.bridge

import com.tayravpn.app.vpn.Action
import com.tayravpn.app.vpn.BlockStatus
import com.tayravpn.app.vpn.HoldPlan
import com.tayravpn.app.vpn.PendingBlockReport
import com.tayravpn.app.vpn.VpnState
import org.json.JSONArray
import org.json.JSONObject

// Перевод сообщений службы :vpn (VpnIpc: JSON подбора, ленты, журнала) в типы моста Pigeon. Чистый Kotlin
// (org.json): проверяет unit-тест ServiceViewsTest.

/** Состояние службы [state] с JSON подбора [view] (VpnIpc.KEY_VIEW; null — служба его не прислала). */
fun statusOf(state: VpnState, view: JSONObject?, serviceBound: Boolean): VpnStatus {
    val (kind, code, action, since) = when (state) {
        VpnState.Disconnected -> Quad(VpnStateKind.DISCONNECTED, null, ManualAction.NONE, null)
        VpnState.Connecting -> Quad(VpnStateKind.CONNECTING, null, ManualAction.NONE, null)
        VpnState.Probing -> Quad(VpnStateKind.PROBING, null, ManualAction.NONE, null)
        is VpnState.Connected -> Quad(VpnStateKind.CONNECTED, null, ManualAction.NONE, state.sinceMillis)
        is VpnState.Checking -> Quad(VpnStateKind.CHECKING, null, ManualAction.NONE, state.sinceMillis)
        VpnState.Selecting -> Quad(VpnStateKind.SELECTING, null, ManualAction.NONE, null)
        VpnState.Reconnecting -> Quad(VpnStateKind.RECONNECTING, null, ManualAction.NONE, null)
        VpnState.Disconnecting -> Quad(VpnStateKind.DISCONNECTING, null, ManualAction.NONE, null)
        is VpnState.Failed -> Quad(VpnStateKind.FAILED, state.code, state.action.toManual(), null)
    }
    val variants = view?.optJSONArray("variants")?.let { a -> List(a.length()) { variantOf(a.getJSONObject(it)) } } ?: emptyList()
    return VpnStatus(
        state = kind,
        errorCode = code,
        action = action,
        connectedSinceMillis = since,
        serviceBound = serviceBound,
        current = view?.optString("current")?.takeIf { view.has("current") },
        variants = variants,
        protocolPinned = view?.optBoolean("protocol_pinned") ?: false,
        placePinned = view?.optBoolean("place_pinned") ?: false,
        revertible = view?.optBoolean("revertible") ?: false,
        lastSwitch = view?.optJSONObject("last_switch")?.let { switchOf(it) },
        settingsApply = view?.optJSONObject("settings_apply")?.let { applyOf(it) },
        blocking = view?.optJSONObject("blocking")?.let { blockingOf(it) },
        blockCheck = view?.optJSONObject("block_check")?.let { blockCheckOf(it) },
        // Шаг подключения (TayraVpnService.view: connect_step) — только при «подключаемся».
        connectStep = view?.optString("connect_step")?.takeIf { view.has("connect_step") && kind == VpnStateKind.CONNECTING },
        hold = view?.optJSONObject("hold")?.let { holdOf(it) },
        // VPN передан другому приложению (TayraVpnService.view: handed_over — только когда передан).
        handedOver = view?.optBoolean("handed_over") ?: false,
    )
}

/** Держащий интерфейс при постоянной VPN (HoldPlan.toJson службы, AlwaysOnHold.kt). */
fun holdOf(o: JSONObject): VpnHold {
    val h = HoldPlan.fromJson(o)
    return VpnHold(reason = h.reason.code, mode = h.mode.code)
}

/** Итог проверок блокировки для экрана (TayraVpnService.view: block_check). */
fun blockCheckOf(o: JSONObject): VpnBlockCheck = VpnBlockCheck(
    verdict = o.getString("verdict"),
    atMillis = o.getLong("at"),
    label = o.getString("label"),
    country = o.getString("country"),
    city = o.getString("city"),
)

/** Итоги, ждущие отчёта (PendingBlockReport.toJson службы). */
fun blockReportsOf(a: JSONArray): List<VpnBlockReport> = List(a.length()) { i ->
    val r = PendingBlockReport.fromJson(a.getJSONObject(i))
    VpnBlockReport(
        reportId = r.reportId,
        checkedAtMillis = r.checkedAtMillis,
        networkType = r.networkType,
        node = r.node,
        endpointId = r.endpointId,
        profile = r.profile,
        checks = r.checks.map { c -> VpnBlockCheckItem(check = c.check.toLong(), result = c.result, bytes = c.bytes, ms = c.ms) },
        verdict = r.verdict,
        fallback = r.fallback,
    )
}

/** Блокировка приложений (BlockStatus.toJson службы). */
fun blockingOf(o: JSONObject): VpnBlocking {
    val b = BlockStatus.fromJson(o)
    return VpnBlocking(active = b.active, allExcept = b.allExcept, apps = b.apps.toLong(), killSwitch = b.killSwitch, problem = b.problem)
}

/** Итог применения настроек (TayraVpnService.recordApply): at, result, code. */
fun applyOf(o: JSONObject): VpnSettingsApply = VpnSettingsApply(
    atMillis = o.getLong("at"),
    result = o.getString("result"),
    code = if (o.has("code")) o.getString("code") else null,
)

private data class Quad(val kind: VpnStateKind, val code: String?, val action: ManualAction, val since: Long?)

fun Action.toManual(): ManualAction = when (this) {
    Action.NONE -> ManualAction.NONE
    Action.RETRY -> ManualAction.RETRY
    Action.GRANT_PERMISSION -> ManualAction.GRANT_PERMISSION
    Action.UPDATE_APP -> ManualAction.UPDATE_APP
    Action.CONTACT_SUPPORT -> ManualAction.CONTACT_SUPPORT
    Action.PICK_PROTOCOL -> ManualAction.PICK_PROTOCOL
    Action.PICK_PLACE_AUTO -> ManualAction.PICK_PLACE_AUTO
}

fun variantOf(o: JSONObject): VpnVariant {
    val p = o.optJSONObject("probe")
    return VpnVariant(
        key = o.getString("key"),
        node = o.getString("node"),
        country = o.getString("country"),
        city = o.getString("city"),
        profile = o.getString("profile"),
        profileLabel = o.getString("label"),
        choicePlace = o.getBoolean("choice_place"),
        choiceProtocol = o.getBoolean("choice_protocol"),
        status = o.getString("status"),
        probeOk = p?.getBoolean("ok"),
        probeMillis = p?.takeIf { it.has("millis") }?.getLong("millis"),
        probeCode = p?.takeIf { it.has("code") }?.getString("code"),
        probeAtMillis = p?.getLong("at"),
    )
}

/** Запись журнала переключений (SwitchRecord.toJson): ключи и имена нод интерфейсу не нужны — подпись и место. */
fun switchOf(o: JSONObject): VpnSwitch {
    val from = o.optJSONObject("from")
    val to = o.optJSONObject("to")
    return VpnSwitch(
        atMillis = o.getLong("at"),
        fromLabel = from?.getString("label"),
        fromCountry = from?.getString("country"),
        fromCity = from?.getString("city"),
        toLabel = to?.getString("label"),
        toCountry = to?.getString("country"),
        toCity = to?.getString("city"),
        reason = o.getString("reason"),
        probed = o.getLong("probed"),
        answered = o.getLong("answered"),
        millis = if (o.has("millis")) o.getLong("millis") else null,
        result = o.getString("result"),
    )
}

fun switchesOf(a: JSONArray): List<VpnSwitch> = List(a.length()) { switchOf(a.getJSONObject(it)) }

/**
 * VPN-движки (`Mobile.engines()`, VpnIpc.MSG_ENGINES_REPLY): имя, версия и встроен ли; лицензии и замены движков
 * интерфейсу не нужны — они в журнале службы.
 */
fun enginesOf(a: JSONArray): List<VpnEngine> = List(a.length()) { i ->
    val o = a.getJSONObject(i)
    VpnEngine(name = o.getString("name"), version = o.getString("version"), built = o.getBoolean("built"))
}

/** Лента службы (VpnIpc.MSG_FEED): тело и сведения (KEY_FEED_META). */
fun feedStateOf(body: ByteArray?, meta: JSONObject): FeedState = FeedState(
    body = body,
    etag = meta.takeIf { it.has("etag") }?.getString("etag"),
    fetchedAtMillis = meta.takeIf { it.has("fetched_at") }?.getLong("fetched_at"),
    fromCache = meta.optBoolean("from_cache"),
    errorCode = meta.takeIf { it.has("error") }?.getString("error"),
    clientUpdate = meta.takeIf { it.has("client_update") }?.getLong("client_update"),
    viaReserve = meta.optBoolean("via_reserve"),
)

/** Источник ленты моста — в JSON службы (FeedSource.toJson); значения проверяет служба. */
fun sourceJson(s: FeedSource): String = JSONObject()
    .put("config_url", s.configUrl)
    .put("device_id", s.deviceId)
    .put("sub_endpoints", JSONArray(s.subEndpoints))
    .put("user_agent", s.userAgent)
    .put("timeout_seconds", s.timeoutSeconds)
    .put("primary_retry_minutes", s.primaryRetryMinutes)
    .toString()
