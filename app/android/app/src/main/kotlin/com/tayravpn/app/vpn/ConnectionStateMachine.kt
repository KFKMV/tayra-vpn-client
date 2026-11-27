package com.tayravpn.app.vpn

// Конечный автомат подключения службы :vpn (docs/01-architecture.md, «Автомат подключения»; VPN-system docs/16,
// «Как сделать стабильным»). Чистый Kotlin без Android: переходы проверяют unit-тесты на JVM.
//
// Каждое событие даёт Transition: принятое — новое состояние, отвергнутое — причина. Отвергнутое событие не
// пропадает молча: слушатель пишет его в журнал (TayraVpnService).

/**
 * Что может сделать пользователь при отказе; показывается кнопкой рядом с текстом ошибки. [PICK_PROTOCOL] — выбранный
 * протокол не отвечает: кнопки «Авто» и «Другой протокол»; [PICK_PLACE_AUTO] — в выбранном месте не отвечает ни один
 * вариант: предложение места «Авто» (служба сама в другую страну не уходит, VPN-system docs/19).
 *
 * [code] — явная строка для IPC (VpnIpc): имена констант в release может менять R8, на них сообщения не опираются.
 */
enum class Action(val code: String) {
    NONE("none"),
    RETRY("retry"),
    GRANT_PERMISSION("grant_permission"),
    UPDATE_APP("update_app"),
    CONTACT_SUPPORT("contact_support"),
    PICK_PROTOCOL("pick_protocol"),
    PICK_PLACE_AUTO("pick_place_auto"),
}

sealed interface VpnState {
    /** Подключения нет. */
    data object Disconnected : VpnState

    /** Готовится TUN и запускается движок. */
    data object Connecting : VpnState

    /** Замер вариантов реальным запросом через туннель (VPN-system docs/19). */
    data object Probing : VpnState

    /** Подключено с момента [sinceMillis]. */
    data class Connected(val sinceMillis: Long) : VpnState

    /**
     * Фоновая проверка текущего варианта; туннель работает. [quiet] — регулярная проверка работающего туннеля (прошлая
     * прошла): её не видно ни интерфейсу, ни уведомлению, ни плитке — они получают «подключено» ([shown]); видна
     * проверка после неудачи (повтор после мягкого отказа, docs/07-configuration.md, «Фоновая проверка не видна»).
     */
    data class Checking(val sinceMillis: Long, val quiet: Boolean) : VpnState

    /** Текущий вариант отказал — подбор другого. */
    data object Selecting : VpnState

    /**
     * Сеть под туннелем сменилась или пропала: служба ждёт сеть, переносит ядро на новую и проверяет текущий вариант
     * (docs/07-configuration.md, «Смена сети»). TUN не закрывается: трафик мимо VPN не уходит.
     */
    data object Reconnecting : VpnState

    /** Останавливается по просьбе пользователя. */
    data object Disconnecting : VpnState

    /** Отказ с кодом (docs/05-errors.md) и ручным действием. */
    data class Failed(val code: String, val action: Action) : VpnState
}

sealed interface VpnEvent {
    data object ConnectRequested : VpnEvent
    data object DisconnectRequested : VpnEvent

    /** Пользователь не дал разрешение VPN (VpnService.prepare). */
    data object PermissionDenied : VpnEvent

    /** TUN создан, движок запущен. */
    data object TunEstablished : VpnEvent

    /** Движок не запустился: код ошибки ядра и что делать. */
    data class EngineFailed(val code: String, val action: Action) : VpnEvent

    data class ProbeSucceeded(val atMillis: Long) : VpnEvent

    /** Ни один вариант не прошёл замер: код и действие (подбор «Авто» — noWorkingFailure). */
    data class ProbeFailed(val code: String, val action: Action = Action.RETRY) : VpnEvent

    /**
     * Началась фоновая проверка текущего варианта. [quiet] — регулярная (неудач подряд нет): не видна пользователю;
     * false — повтор после неудачи (SwitchGuard.failsInRow > 0): «Проверка…» видна.
     */
    data class CheckStarted(val quiet: Boolean) : VpnEvent
    data object CheckPassed : VpnEvent

    /** Проверка не прошла, но порог неудач подряд ещё не достигнут (AutoParams.failsBeforeSwitch): туннель тот же. */
    data object CheckSoftFailed : VpnEvent

    /** Порог достигнут: текущий вариант считается отказавшим — подбор. */
    data object CheckFailed : VpnEvent

    /** Смена варианта без отказа: «Вернуть», возврат на основной, смена выбора в ленте. */
    data object SelectionStarted : VpnEvent

    /** Подбор кончился: подключено (с [atMillis] — начало подключения, время на экране не сбрасывается). */
    data class SelectionSucceeded(val atMillis: Long) : VpnEvent
    data class SelectionFailed(val code: String, val action: Action = Action.RETRY) : VpnEvent

    /** Wi-Fi ↔ мобильная сеть и т. п. (ConnectivityManager.NetworkCallback). */
    data object NetworkChanged : VpnEvent
    data object NetworkLost : VpnEvent

    /** Новая сеть под туннелем есть: ядро переносится на неё, текущий вариант проверяется заново (всё ещё Reconnecting). */
    data object NetworkAvailable : VpnEvent

    /** Текущий вариант ответил на новой сети: снова подключено (с [atMillis] — начало подключения, не сбрасывается). */
    data class ReconnectSucceeded(val atMillis: Long) : VpnEvent

    /**
     * Система отозвала VPN (VpnService.onRevoke): другое VPN-приложение или пользователь в настройках. Это не отказ
     * подключения: VPN передан другому приложению, служба сама не переподключается (AutoStart.kt, «борьба» за VPN), а
     * экран и уведомление пишут «VPN передан другому приложению» с «Подключить».
     */
    data object Revoked : VpnEvent

    /** Движок и TUN остановлены. */
    data object Stopped : VpnEvent
}

/** Итог события: [to] — новое состояние (null — событие отвергнуто, причина в [rejected]). */
data class Transition(val from: VpnState, val event: VpnEvent, val to: VpnState?, val rejected: String?) {
    val accepted: Boolean get() = to != null

    /**
     * Принятый переход, которого не видно снаружи ([shown] до и после одинаков): начало и конец регулярной проверки
     * работающего туннеля. Служба не пишет такой переход отдельной строкой и не шлёт его интерфейсу (вместо этого —
     * строка «routine check passed», сворачиваемая в ×N; docs/07-configuration.md, «Фоновая проверка не видна»).
     */
    val invisible: Boolean get() = to != null && from.shown() == to.shown()
}

/**
 * Состояние, которое видит пользователь (интерфейс, постоянное уведомление, плитка): регулярная проверка работающего
 * туннеля ([VpnState.Checking.quiet]) — «подключено» с тем же началом; остальные — как есть. Подстановка явная: она
 * описана в docs/07-configuration.md («Фоновая проверка не видна»), а каждая проверка — строкой журнала службы.
 */
fun VpnState.shown(): VpnState = if (this is VpnState.Checking && quiet) VpnState.Connected(sinceMillis) else this

/** Коды отказов самой службы (не ядра) — описаны в docs/05-errors.md. */
object VpnErrorCodes {
    const val PERMISSION_DENIED = "vpn_permission_denied"

    /**
     * Отзыв VPN системой. С 29.10.2026 не состояние отказа (VpnEvent.Revoked → «не подключено», VPN передан другому
     * приложению); код остаётся в журналах прежних версий и в docs/05-errors.md.
     */
    const val REVOKED = "vpn_revoked"
}

/**
 * Переход из [state] по [event]; null — в этом состоянии событие не имеет смысла.
 */
fun next(state: VpnState, event: VpnEvent): VpnState? = when (event) {
    VpnEvent.ConnectRequested -> when (state) {
        VpnState.Disconnected, is VpnState.Failed -> VpnState.Connecting
        else -> null
    }
    VpnEvent.DisconnectRequested -> when (state) {
        VpnState.Disconnected, VpnState.Disconnecting -> null
        // Отказ — уже без туннеля: «Отключить» просто убирает ошибку.
        is VpnState.Failed -> VpnState.Disconnected
        else -> VpnState.Disconnecting
    }
    VpnEvent.PermissionDenied -> when (state) {
        VpnState.Connecting -> VpnState.Failed(VpnErrorCodes.PERMISSION_DENIED, Action.GRANT_PERMISSION)
        else -> null
    }
    VpnEvent.TunEstablished -> if (state == VpnState.Connecting) VpnState.Probing else null
    is VpnEvent.EngineFailed -> when (state) {
        VpnState.Connecting, VpnState.Probing, VpnState.Selecting, VpnState.Reconnecting,
        is VpnState.Connected, is VpnState.Checking -> VpnState.Failed(event.code, event.action)
        else -> null
    }
    is VpnEvent.ProbeSucceeded -> if (state == VpnState.Probing) VpnState.Connected(event.atMillis) else null
    is VpnEvent.ProbeFailed -> if (state == VpnState.Probing) VpnState.Failed(event.code, event.action) else null
    is VpnEvent.CheckStarted -> (state as? VpnState.Connected)?.let { VpnState.Checking(it.sinceMillis, event.quiet) }
    VpnEvent.CheckPassed, VpnEvent.CheckSoftFailed -> (state as? VpnState.Checking)?.let { VpnState.Connected(it.sinceMillis) }
    // После переподключения текущий вариант не ответил на новой сети (протокол «Авто») — тоже подбор.
    VpnEvent.CheckFailed -> if (state is VpnState.Checking || state == VpnState.Reconnecting) VpnState.Selecting else null
    VpnEvent.SelectionStarted -> if (state is VpnState.Connected || state is VpnState.Checking) VpnState.Selecting else null
    is VpnEvent.SelectionSucceeded -> if (state == VpnState.Selecting) VpnState.Connected(event.atMillis) else null
    is VpnEvent.SelectionFailed -> if (state == VpnState.Selecting) VpnState.Failed(event.code, event.action) else null
    VpnEvent.NetworkChanged, VpnEvent.NetworkLost -> when (state) {
        is VpnState.Connected, is VpnState.Checking, VpnState.Probing, VpnState.Selecting -> VpnState.Reconnecting
        VpnState.Reconnecting -> VpnState.Reconnecting
        else -> null
    }
    VpnEvent.NetworkAvailable -> if (state == VpnState.Reconnecting) VpnState.Reconnecting else null
    is VpnEvent.ReconnectSucceeded -> if (state == VpnState.Reconnecting) VpnState.Connected(event.atMillis) else null
    // VPN передан другому приложению: «не подключено» без ошибки (отказ уже без туннеля — тоже: причина теперь передача).
    // Отключение и так кончится «не подключено» (Stopped).
    VpnEvent.Revoked -> when (state) {
        VpnState.Disconnected, VpnState.Disconnecting -> null
        else -> VpnState.Disconnected
    }
    VpnEvent.Stopped -> if (state == VpnState.Disconnecting) VpnState.Disconnected else null
}

/**
 * Автомат с текущим состоянием. [onTransition] получает каждое событие — и принятое, и отвергнутое.
 * Не потокобезопасен: служба зовёт его из одного потока (главного).
 */
class ConnectionStateMachine(
    initial: VpnState = VpnState.Disconnected,
    private val onTransition: (Transition) -> Unit,
) {
    var state: VpnState = initial
        private set

    fun handle(event: VpnEvent): Transition {
        val to = next(state, event)
        val t = Transition(
            from = state,
            event = event,
            to = to,
            rejected = if (to == null) "event ${event.name()} is not valid in state ${state.name()}" else null,
        )
        if (to != null) state = to
        onTransition(t)
        return t
    }
}

/** Имя для журнала: без параметров (код ошибки — отдельно), без адресов и ключей. */
// Имена — явные строки, а не this::class.simpleName: в release R8 переименовывает классы (VpnState$Connecting → «b»),
// а имя состояния уходит в IPC (VpnIpc.stateMessage/parseState) — интерфейс не узнавал ни одного состояния службы и
// показывал «VPN-служба не отвечает» (полевой отчёт 25.10.2026, сборка ede10b6).
fun VpnState.name(): String = when (this) {
    VpnState.Disconnected -> "Disconnected"
    VpnState.Connecting -> "Connecting"
    VpnState.Probing -> "Probing"
    is VpnState.Connected -> "Connected"
    is VpnState.Checking -> "Checking"
    VpnState.Selecting -> "Selecting"
    VpnState.Reconnecting -> "Reconnecting"
    VpnState.Disconnecting -> "Disconnecting"
    is VpnState.Failed -> "Failed"
}

fun VpnEvent.name(): String = when (this) {
    VpnEvent.ConnectRequested -> "ConnectRequested"
    VpnEvent.DisconnectRequested -> "DisconnectRequested"
    VpnEvent.PermissionDenied -> "PermissionDenied"
    VpnEvent.TunEstablished -> "TunEstablished"
    is VpnEvent.EngineFailed -> "EngineFailed"
    is VpnEvent.ProbeSucceeded -> "ProbeSucceeded"
    is VpnEvent.ProbeFailed -> "ProbeFailed"
    is VpnEvent.CheckStarted -> "CheckStarted"
    VpnEvent.CheckPassed -> "CheckPassed"
    VpnEvent.CheckSoftFailed -> "CheckSoftFailed"
    VpnEvent.CheckFailed -> "CheckFailed"
    VpnEvent.SelectionStarted -> "SelectionStarted"
    is VpnEvent.SelectionSucceeded -> "SelectionSucceeded"
    is VpnEvent.SelectionFailed -> "SelectionFailed"
    VpnEvent.NetworkChanged -> "NetworkChanged"
    VpnEvent.NetworkLost -> "NetworkLost"
    VpnEvent.NetworkAvailable -> "NetworkAvailable"
    is VpnEvent.ReconnectSucceeded -> "ReconnectSucceeded"
    VpnEvent.Revoked -> "Revoked"
    VpnEvent.Stopped -> "Stopped"
}

/** Кнопка постоянного уведомления. */
enum class StatusButton { DISCONNECT, CANCEL, CONNECT }

/**
 * Какая кнопка в постоянном уведомлении при [state] (чистое правило — тест на JVM; рисует её VpnNotifications.status):
 * идёт подключение — «Отменить»; работает, проверяется, подбирается или переподключается — «Отключить»; не подключено
 * или отказ — «Подключить»; отключается — без кнопки.
 */
fun statusButton(state: VpnState): StatusButton? = when (state) {
    VpnState.Connecting, VpnState.Probing -> StatusButton.CANCEL
    is VpnState.Connected, is VpnState.Checking, VpnState.Selecting, VpnState.Reconnecting -> StatusButton.DISCONNECT
    VpnState.Disconnected, is VpnState.Failed -> StatusButton.CONNECT
    VpnState.Disconnecting -> null
}
