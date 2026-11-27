package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionStateMachineTest {
    private val log = mutableListOf<Transition>()
    private fun machine(initial: VpnState = VpnState.Disconnected) = ConnectionStateMachine(initial) { log += it }

    /** Подаёт события по порядку; каждое должно быть принято. */
    private fun ConnectionStateMachine.feed(vararg events: VpnEvent): VpnState {
        for (e in events) {
            val t = handle(e)
            assertTrue("rejected: ${t.rejected}", t.accepted)
        }
        return state
    }

    @Test
    fun happyPathAndDisconnect() {
        val m = machine()
        assertEquals(VpnState.Connected(100), m.feed(VpnEvent.ConnectRequested, VpnEvent.TunEstablished, VpnEvent.ProbeSucceeded(100)))
        assertEquals(VpnState.Disconnected, m.feed(VpnEvent.DisconnectRequested, VpnEvent.Stopped))
        assertEquals(5, log.size)
    }

    @Test
    fun backgroundCheckKeepsConnectionTime() {
        val m = machine(VpnState.Connected(100))
        assertEquals(VpnState.Checking(100, quiet = true), m.feed(VpnEvent.CheckStarted(quiet = true)))
        assertEquals(VpnState.Connected(100), m.feed(VpnEvent.CheckPassed))
        assertEquals(VpnState.Selecting, m.feed(VpnEvent.CheckStarted(quiet = true), VpnEvent.CheckFailed))
        assertEquals(VpnState.Connected(200), m.feed(VpnEvent.SelectionSucceeded(200)))
    }

    /**
     * Полевой отчёт 11.11.2026 (сборка 25): каждую минуту «checking» → «connected» в журнале интерфейса и в уведомлении —
     * владелец принял это за постоянные переподключения. Регулярная проверка снаружи не видна: интерфейс, уведомление и
     * плитка получают «подключено»; видна только проверка после неудачи.
     */
    @Test
    fun routineCheckIsInvisible() {
        val m = machine(VpnState.Connected(100))
        m.feed(VpnEvent.CheckStarted(quiet = true), VpnEvent.CheckPassed)
        assertEquals(2, log.size)
        assertTrue(log.all { it.invisible })
        assertEquals(VpnState.Connected(100), VpnState.Checking(100, quiet = true).shown())
        assertEquals(TileLook.ON, tileLook(VpnState.Checking(100, quiet = true).shown()))
        // Мягкий отказ регулярной проверки тоже не меняет видимого: «подключено»; повтор — уже видимая проверка.
        log.clear()
        m.feed(VpnEvent.CheckStarted(quiet = true), VpnEvent.CheckSoftFailed)
        assertTrue(log.all { it.invisible })
        log.clear()
        assertEquals(VpnState.Checking(100, quiet = false), m.feed(VpnEvent.CheckStarted(quiet = false)))
        assertEquals(VpnState.Checking(100, quiet = false), m.state.shown())
        assertFalse(log.single().invisible)
        assertFalse(m.handle(VpnEvent.CheckPassed).invisible)
        // Отказ после регулярной проверки виден: подбор.
        log.clear()
        m.feed(VpnEvent.CheckStarted(quiet = true), VpnEvent.CheckFailed)
        assertEquals(listOf(true, false), log.map { it.invisible })
        // Отвергнутое событие — не «невидимый переход»: оно пишется в журнал как отвергнутое.
        assertFalse(machine(VpnState.Disconnected).handle(VpnEvent.CheckPassed).invisible)
    }

    @Test
    fun selectionFailureNeedsRetry() {
        val m = machine(VpnState.Selecting)
        assertEquals(VpnState.Failed("probe_all_failed", Action.RETRY), m.feed(VpnEvent.SelectionFailed("probe_all_failed")))
        // «Повторить» — снова подключение.
        assertEquals(VpnState.Connecting, m.feed(VpnEvent.ConnectRequested))
    }

    @Test
    fun softCheckFailureKeepsTheConnection() {
        // Порог не достигнут: туннель тот же, время подключения не сбрасывается.
        val m = machine(VpnState.Connected(100))
        assertEquals(VpnState.Connected(100), m.feed(VpnEvent.CheckStarted(quiet = true), VpnEvent.CheckSoftFailed))
        assertFalse(m.handle(VpnEvent.CheckSoftFailed).accepted)
    }

    @Test
    fun switchWithoutFailureKeepsTheConnectionTime() {
        // «Вернуть», возврат на основной, смена выбора в ленте.
        val m = machine(VpnState.Connected(100))
        assertEquals(VpnState.Selecting, m.feed(VpnEvent.SelectionStarted))
        assertEquals(VpnState.Connected(100), m.feed(VpnEvent.SelectionSucceeded(100)))
        assertFalse(machine(VpnState.Disconnected).handle(VpnEvent.SelectionStarted).accepted)
    }

    @Test
    fun pinnedProtocolAndPlaceFailuresCarryTheirActions() {
        val m = machine(VpnState.Selecting)
        assertEquals(
            VpnState.Failed("protocol_not_responding", Action.PICK_PROTOCOL),
            m.feed(VpnEvent.SelectionFailed("protocol_not_responding", Action.PICK_PROTOCOL)),
        )
        val p = machine(VpnState.Probing)
        assertEquals(
            VpnState.Failed("place_not_responding", Action.PICK_PLACE_AUTO),
            p.feed(VpnEvent.ProbeFailed("place_not_responding", Action.PICK_PLACE_AUTO)),
        )
    }

    @Test
    fun networkChangeReconnectsWithoutClosingTunnel() {
        val m = machine(VpnState.Connected(1))
        assertEquals(VpnState.Reconnecting, m.feed(VpnEvent.NetworkChanged))
        assertEquals(VpnState.Reconnecting, m.feed(VpnEvent.NetworkLost))
        // Новая сеть: проверка текущего варианта идёт в том же состоянии («Переподключение…»), время подключения — прежнее.
        assertEquals(VpnState.Reconnecting, m.feed(VpnEvent.NetworkAvailable))
        assertEquals(VpnState.Connected(1), m.feed(VpnEvent.ReconnectSucceeded(1)))
    }

    /**
     * Полевой случай 26.10.2026: Wi-Fi → нет сети → LTE. Потеря сети — не отказ: «Переподключение…», а не
     * «Не подключено»; без Disconnecting/Stopped (TUN не закрывается); проверки во время ожидания не идут.
     */
    @Test
    fun wifiThenNoNetworkThenLte() {
        val m = machine(VpnState.Connected(5))
        assertEquals(VpnState.Checking(5, quiet = true), m.feed(VpnEvent.CheckStarted(quiet = true)))
        // Wi-Fi пропал посреди проверки: переподключение, а не мягкий отказ проверки.
        assertEquals(VpnState.Reconnecting, m.feed(VpnEvent.NetworkLost))
        // Ответ проверки старой сети в Reconnecting не принимается.
        assertFalse(m.handle(VpnEvent.CheckSoftFailed).accepted)
        assertFalse(m.handle(VpnEvent.CheckPassed).accepted)
        // Пришла LTE: проверки на ней, затем снова подключено.
        assertEquals(VpnState.Reconnecting, m.feed(VpnEvent.NetworkAvailable))
        assertEquals(VpnState.Connected(5), m.feed(VpnEvent.ReconnectSucceeded(5)))
        assertTrue(log.none { it.to == VpnState.Disconnecting || it.to is VpnState.Failed })
        // На LTE вариант так и не ответил: «Авто» — подбор, закреплённый протокол — отказ с кодом.
        val auto = machine(VpnState.Reconnecting)
        assertEquals(VpnState.Selecting, auto.feed(VpnEvent.CheckFailed))
        val pinned = machine(VpnState.Reconnecting)
        assertEquals(
            VpnState.Failed("protocol_not_responding", Action.PICK_PROTOCOL),
            pinned.feed(VpnEvent.EngineFailed("protocol_not_responding", Action.PICK_PROTOCOL)),
        )
        // Сети не дождались — отказ network_unavailable (служба закрывает TUN с записью в журнале).
        val none = machine(VpnState.Reconnecting)
        assertEquals(VpnState.Failed("network_unavailable", Action.RETRY), none.feed(VpnEvent.EngineFailed("network_unavailable", Action.RETRY)))
        // «Отключить» из шторки во время переподключения.
        assertEquals(VpnState.Disconnecting, machine(VpnState.Reconnecting).feed(VpnEvent.DisconnectRequested))
    }

    @Test
    fun notificationButtonFollowsTheState() {
        assertEquals(StatusButton.CANCEL, statusButton(VpnState.Connecting))
        assertEquals(StatusButton.DISCONNECT, statusButton(VpnState.Connected(1)))
        assertEquals(StatusButton.DISCONNECT, statusButton(VpnState.Reconnecting))
        assertEquals(StatusButton.CONNECT, statusButton(VpnState.Failed("network_unavailable", Action.RETRY)))
        assertEquals(StatusButton.CONNECT, statusButton(VpnState.Disconnected))
        assertNull(statusButton(VpnState.Disconnecting))
    }

    /**
     * VPN забрало другое приложение (onRevoke): «не подключено» без ошибки — это передача, а не отказ; ни одно событие
     * автомата само подключение не начинает (ConnectRequested шлют только приложение, уведомление, плитка, постоянная VPN
     * и загрузка — AutoStart.kt).
     */
    @Test
    fun revokedBySystemIsAHandOverNotAFailure() {
        for (s in listOf(VpnState.Connecting, VpnState.Probing, VpnState.Connected(1), VpnState.Checking(1, quiet = false), VpnState.Selecting, VpnState.Reconnecting)) {
            val m = machine(s)
            assertEquals(s.name(), VpnState.Disconnected, m.feed(VpnEvent.Revoked))
        }
        // Отказ уже без туннеля: ошибка уходит, причина теперь — передача.
        assertEquals(VpnState.Disconnected, machine(VpnState.Failed("network_unavailable", Action.RETRY)).feed(VpnEvent.Revoked))
        assertFalse(machine().handle(VpnEvent.Revoked).accepted)
        // После передачи без нового «Подключить» служба остаётся «не подключено»: сеть, проверки и подбор её не будят.
        val m = machine(VpnState.Connected(1))
        m.feed(VpnEvent.Revoked)
        for (e in listOf(VpnEvent.NetworkAvailable, VpnEvent.NetworkChanged, VpnEvent.CheckStarted(quiet = true), VpnEvent.CheckFailed, VpnEvent.SelectionStarted)) {
            assertFalse(e.name(), m.handle(e).accepted)
        }
        assertEquals(VpnState.Disconnected, m.state)
        assertEquals(StatusButton.CONNECT, statusButton(m.state))
    }

    @Test
    fun permissionDenied() {
        val m = machine()
        assertEquals(
            VpnState.Failed(VpnErrorCodes.PERMISSION_DENIED, Action.GRANT_PERMISSION),
            m.feed(VpnEvent.ConnectRequested, VpnEvent.PermissionDenied),
        )
    }

    @Test
    fun engineNotBuiltInSkeleton() {
        // Каркас Ф0-1: ядра не встроены — служба сразу сообщает engine_not_built.
        val m = machine()
        assertEquals(
            VpnState.Failed("engine_not_built", Action.UPDATE_APP),
            m.feed(VpnEvent.ConnectRequested, VpnEvent.EngineFailed("engine_not_built", Action.UPDATE_APP)),
        )
        assertEquals(VpnState.Disconnected, m.feed(VpnEvent.DisconnectRequested))
    }

    @Test
    fun disconnectFromEveryActiveState() {
        for (s in listOf(VpnState.Connecting, VpnState.Probing, VpnState.Connected(1), VpnState.Checking(1, quiet = false), VpnState.Selecting, VpnState.Reconnecting)) {
            assertEquals(s.name(), VpnState.Disconnecting, machine(s).feed(VpnEvent.DisconnectRequested))
        }
    }

    /**
     * Полевой отчёт 0.1.4: «Подключить» и сразу «Отключить». Итоги запуска (TUN, ядро, замер, отказ), пришедшие после
     * остановки, автомат не принимает: остановка доходит до Disconnected, и уведомление с плиткой — «не подключено».
     */
    @Test
    fun stopBeforeTheStartCompletes() {
        val m = machine()
        assertEquals(VpnState.Disconnecting, m.feed(VpnEvent.ConnectRequested, VpnEvent.DisconnectRequested))
        for (late in listOf(
            VpnEvent.TunEstablished, VpnEvent.ProbeSucceeded(1), VpnEvent.ProbeFailed("probe_failed"),
            VpnEvent.EngineFailed("tun_establish_failed", Action.RETRY), VpnEvent.PermissionDenied, VpnEvent.NetworkChanged,
        )) {
            assertFalse(late.name(), m.handle(late).accepted)
            assertEquals(VpnState.Disconnecting, m.state)
        }
        assertEquals(VpnState.Disconnected, m.feed(VpnEvent.Stopped))
        assertEquals(StatusButton.CONNECT, statusButton(m.state))
        assertEquals(TileLook.OFF, tileLook(m.state))
        // Отвергнутые итоги не пропали молча: каждый — в слушателе (служба пишет их в журнал).
        assertEquals(6, log.count { !it.accepted })
    }

    /** Остановка во время подбора «Авто» (замер при подключении и подбор после отказа): его итог не принимается. */
    @Test
    fun stopDuringAuto() {
        val probing = machine()
        assertEquals(VpnState.Disconnecting, probing.feed(VpnEvent.ConnectRequested, VpnEvent.TunEstablished, VpnEvent.DisconnectRequested))
        assertFalse(probing.handle(VpnEvent.ProbeSucceeded(5)).accepted)
        assertFalse(probing.handle(VpnEvent.ProbeFailed("no_working_endpoint")).accepted)
        assertEquals(VpnState.Disconnected, probing.feed(VpnEvent.Stopped))

        val selecting = machine(VpnState.Connected(1))
        assertEquals(VpnState.Disconnecting, selecting.feed(VpnEvent.CheckStarted(quiet = false), VpnEvent.CheckFailed, VpnEvent.DisconnectRequested))
        for (late in listOf(VpnEvent.SelectionSucceeded(1), VpnEvent.SelectionFailed("no_working_endpoint"), VpnEvent.CheckPassed, VpnEvent.Revoked)) {
            assertFalse(late.name(), selecting.handle(late).accepted)
        }
        assertEquals(VpnState.Disconnected, selecting.feed(VpnEvent.Stopped))
    }

    /** Двойное «Отключить» (приложение и шторка): второе отвергается с причиной, остановка одна. */
    @Test
    fun doubleStop() {
        val m = machine(VpnState.Connecting)
        assertEquals(VpnState.Disconnecting, m.feed(VpnEvent.DisconnectRequested))
        val second = m.handle(VpnEvent.DisconnectRequested)
        assertFalse(second.accepted)
        assertTrue(second.rejected!!.contains("Disconnecting"))
        assertEquals(VpnState.Disconnected, m.feed(VpnEvent.Stopped))
        assertFalse(m.handle(VpnEvent.DisconnectRequested).accepted)
        assertFalse(m.handle(VpnEvent.Stopped).accepted)
        assertEquals(VpnState.Disconnected, m.state)
    }

    /**
     * «Подключить» → «Отключить» → «Подключить»: пока идёт остановка, новое подключение отвергается (с причиной), после
     * Stopped — принимается; итоги первого подключения для второго устаревшие (номер подключения сменился, RunGuard.kt).
     */
    @Test
    fun startStopStart() {
        val m = machine()
        var ticket = RunTicket(connection = 0, run = 0)
        m.feed(VpnEvent.ConnectRequested)
        ticket = RunTicket(ticket.connection + 1, ticket.run + 1)
        val first = ticket
        m.feed(VpnEvent.DisconnectRequested)
        ticket = RunTicket(ticket.connection + 1, ticket.run + 1) // endRun
        assertFalse(m.handle(VpnEvent.ConnectRequested).accepted)
        assertEquals(VpnState.Connecting, m.feed(VpnEvent.Stopped, VpnEvent.ConnectRequested))
        ticket = RunTicket(ticket.connection + 1, ticket.run + 1)
        assertEquals(ReplyFate.STALE, replyFate(first, ticket))
        assertEquals(VpnState.Connected(9), m.feed(VpnEvent.TunEstablished, VpnEvent.ProbeSucceeded(9)))
    }

    @Test
    fun invalidEventsAreRejectedAndReported() {
        val m = machine()
        val t = m.handle(VpnEvent.ProbeSucceeded(1))
        assertFalse(t.accepted)
        assertNull(t.to)
        assertNotNull(t.rejected)
        assertTrue(t.rejected!!.contains("ProbeSucceeded") && t.rejected!!.contains("Disconnected"))
        assertEquals(VpnState.Disconnected, m.state)
        // Слушатель получил и отвергнутое событие: молча оно не пропадает.
        assertEquals(t, log.single())
        // Двойное «Подключить» не начинает второе подключение.
        machine(VpnState.Connecting).handle(VpnEvent.ConnectRequested).also { assertFalse(it.accepted) }
    }

    @Test
    fun everyStateHasAWayOut() {
        // Из любого состояния можно прийти в Disconnected — нет тупиков без ручного действия.
        val states = listOf(
            VpnState.Disconnected, VpnState.Connecting, VpnState.Probing, VpnState.Connected(1), VpnState.Checking(1, quiet = false),
            VpnState.Selecting, VpnState.Reconnecting, VpnState.Disconnecting, VpnState.Failed("x", Action.RETRY),
        )
        for (s in states) {
            var cur: VpnState = s
            var steps = 0
            while (cur != VpnState.Disconnected && steps < 3) {
                cur = next(cur, VpnEvent.DisconnectRequested) ?: next(cur, VpnEvent.Stopped) ?: break
                steps++
            }
            assertEquals(s.name(), VpnState.Disconnected, cur)
        }
    }

    /**
     * Имена состояний уходят в IPC и сравниваются со строками VpnIpc.parseState, поэтому они явные и не зависят
     * от имён классов: в release R8 их переименовывает (полевой отчёт 25.10.2026).
     */
    @Test
    fun stateNamesAreStableStrings() {
        val expected = mapOf(
            VpnState.Disconnected to "Disconnected",
            VpnState.Connecting to "Connecting",
            VpnState.Probing to "Probing",
            VpnState.Connected(1) to "Connected",
            VpnState.Checking(1, quiet = false) to "Checking",
            VpnState.Selecting to "Selecting",
            VpnState.Reconnecting to "Reconnecting",
            VpnState.Disconnecting to "Disconnecting",
            VpnState.Failed("x", Action.RETRY) to "Failed",
        )
        for ((state, name) in expected) assertEquals(name, state.name())
    }
}
