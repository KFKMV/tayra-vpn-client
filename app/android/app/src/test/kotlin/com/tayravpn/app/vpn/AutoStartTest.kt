package com.tayravpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/**
 * Подключение при включении телефона и передача VPN другому приложению (AutoStart.kt): решения без Android. Главное —
 * `VpnService.prepare` (лямбда `permitted`) не зовётся, пока VPN у другого приложения: он забрал бы его.
 */
class AutoStartTest {
    private val log = mutableListOf<Pair<String, String>>()

    private class MemoryFile(var text: String? = null, val failWrite: Boolean = false, val failDelete: Boolean = false) : TextFile {
        override fun read(): String? = text

        override fun delete(): Boolean {
            if (failDelete) return false
            text = null
            return true
        }

        override fun write(text: String) {
            if (failWrite) throw IOException("disk full")
            this.text = text
        }
    }

    private val never: () -> Boolean = { throw AssertionError("vpn prepare must not be called") }

    @Test
    fun connectsAfterABootWithThePermission() {
        val d = bootDecision(connectOnBoot = true, blockWanted = false, serviceRunning = false, otherVpn = { false }, permitted = { true })
        assertEquals(BootStep.CONNECT, d.step)
        assertNull(d.code)
        // Блокировка нужна тоже — всё равно CONNECT: служба сначала поднимает её, затем подключается (не взаимоисключение).
        assertEquals(BootStep.CONNECT, bootDecision(true, true, false, { false }, { true }).step)
    }

    @Test
    fun noPermissionAfterABootIsANoticeNotAConnect() {
        val d = bootDecision(connectOnBoot = true, blockWanted = true, serviceRunning = false, otherVpn = { false }, permitted = { false })
        assertEquals(BootStep.NONE, d.step)
        assertEquals(AutoStartCodes.NO_PERMISSION, d.code)
        assertTrue(d.why.contains("no vpn permission"))
        // Подключение при включении выключено — уведомления нет, только строка журнала (как у блокировки до 29.10.2026).
        val block = bootDecision(connectOnBoot = false, blockWanted = true, serviceRunning = false, otherVpn = { false }, permitted = { false })
        assertEquals(BootStep.NONE, block.step)
        assertNull(block.code)
    }

    @Test
    fun anotherVpnAfterABootIsLeftAloneWithoutAskingPrepare() {
        val d = bootDecision(connectOnBoot = true, blockWanted = true, serviceRunning = false, otherVpn = { true }, permitted = never)
        assertEquals(BootStep.NONE, d.step)
        assertEquals(AutoStartCodes.OTHER_VPN, d.code)
        assertEquals(BootStep.NONE, bootDecision(false, true, false, { true }, never).step)
    }

    @Test
    fun nothingWantedStartsNothingAndAsksNothing() {
        val d = bootDecision(connectOnBoot = false, blockWanted = false, serviceRunning = false, otherVpn = { throw AssertionError() }, permitted = never)
        assertEquals(BootStep.NONE, d.step)
        assertNull(d.code)
        assertEquals(BootStep.BLOCK, bootDecision(false, true, false, { false }, { true }).step)
    }

    @Test
    fun aRunningServiceDecidesItself() {
        // Android раньше BOOT_COMPLETED запустил постоянную VPN: видимая сеть VPN может быть её — чужой VPN не проверяется.
        val d = bootDecision(connectOnBoot = true, blockWanted = false, serviceRunning = true, otherVpn = { throw AssertionError() }, permitted = never)
        assertEquals(BootStep.CONNECT, d.step)
        assertTrue(d.why.contains("already runs"))
    }

    @Test
    fun unknownOtherVpnGoesOnVisibly() {
        val d = bootDecision(true, false, false, { null }, { true })
        assertEquals(BootStep.CONNECT, d.step)
        assertTrue(d.why.contains("did not tell whether another vpn is on"))
    }

    @Test
    fun theServiceConnectsOnlyWithASignInAndASavedFeed() {
        assertNull(bootConnectProblem(signedIn = true, savedFeed = true))
        assertEquals(AutoStartCodes.SIGNED_OUT, bootConnectProblem(signedIn = false, savedFeed = true))
        assertEquals(AutoStartCodes.SIGNED_OUT, bootConnectProblem(signedIn = false, savedFeed = false))
        assertEquals(AutoStartCodes.NO_FEED, bootConnectProblem(signedIn = true, savedFeed = false))
    }

    @Test
    fun aHandedOverVpnIsNotTakenBackInTheBackground() {
        assertFalse(backgroundClaim(handedOver = true, otherVpn = null).allowed)
        assertFalse(backgroundClaim(handedOver = true, otherVpn = false).allowed)
        assertFalse(backgroundClaim(handedOver = false, otherVpn = true).allowed)
        assertTrue(backgroundClaim(handedOver = false, otherVpn = false).allowed)
        assertTrue(backgroundClaim(handedOver = false, otherVpn = null).allowed)
        assertTrue(backgroundClaim(handedOver = true, otherVpn = null).why.contains("does not take it back"))
    }

    @Test
    fun onlyTheUserTakesTheVpnBack() {
        for (o in listOf("interface", "notification", "tile")) assertTrue(o, connectTakesBack(o))
        // После обновления, загрузки и постоянной VPN — не действие пользователя (постоянную VPN служба пускает отдельно:
        // VPN ей дал сам Android).
        for (o in listOf("after-update", "boot", "always-on")) assertFalse(o, connectTakesBack(o))
    }

    @Test
    fun handOverMarkRoundTripsAndClearsVisibly() {
        val f = MemoryFile()
        val m = HandOverMark(f) { l, s -> log += l to s }
        assertNull(m.at())
        m.clear("nothing to clear")
        assertTrue(log.isEmpty())
        m.set(1_800_000_000_000L)
        assertEquals(1_800_000_000_000L, m.at())
        m.clear("a reboot")
        assertNull(m.at())
        assertTrue(log.any { it.first == "info" && it.second == "hand-over mark cleared: a reboot" })
    }

    @Test
    fun damagedOrUnsavedHandOverMarkIsLogged() {
        val damaged = HandOverMark(MemoryFile("{broken")) { l, s -> log += l to s }
        assertNull(damaged.at())
        assertTrue(log.any { it.first == "warn" && it.second.contains("damaged") })
        HandOverMark(MemoryFile(failWrite = true)) { l, s -> log += l to s }.set(1)
        assertTrue(log.any { it.first == "error" && it.second.contains("not saved") })
        HandOverMark(MemoryFile("""{"at_ms":1}""", failDelete = true)) { l, s -> log += l to s }.clear("user connect")
        assertTrue(log.any { it.first == "error" && it.second.contains("not removed") })
    }

    @Test
    fun handOverAndBootNoticesFollowTheState() {
        for (k in listOf(NoticeKind.HANDED_OVER, NoticeKind.BOOT_NOT_CONNECTED)) {
            assertNull(NoticeRules.timeoutMs(k))
            assertTrue(NoticeRules.decide(k, NoticeEvent.VPN_CONNECTED) is NoticeStep.Remove)
            assertTrue(NoticeRules.decide(k, NoticeEvent.APP_OPENED) is NoticeStep.Remove)
            assertEquals(NoticeStep.Keep, NoticeRules.decide(k, NoticeEvent.VPN_OFF))
        }
    }
}
