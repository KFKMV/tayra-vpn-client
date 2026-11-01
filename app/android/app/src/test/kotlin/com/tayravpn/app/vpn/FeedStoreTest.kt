package com.tayravpn.app.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Секреты в памяти; [unreadable] — имена, чтение которых «не расшифровывается». */
class MemorySecrets : Secrets {
    val data = mutableMapOf<String, ByteArray>()
    val unreadable = mutableSetOf<String>()

    override fun read(name: String): ByteArray? {
        if (name in unreadable && name in data) throw SecretUnreadable("keystore key is gone")
        return data[name]
    }

    override fun write(name: String, value: ByteArray) {
        data[name] = value
    }

    override fun delete(name: String) {
        data.remove(name)
        unreadable.remove(name)
    }
}

class FeedStoreTest {
    private val log = mutableListOf<Pair<String, String>>()
    private val secrets = MemorySecrets()
    private val store = FeedStore(secrets) { level, m -> log += level to m }

    private fun source(device: Long = 11) = FeedSource(
        configUrl = "https://sub.example.net/sub/devtok$device?format=native-v1",
        deviceId = device,
        subEndpoints = listOf("https://sub.example.org"),
        userAgent = "TayraAndroid/0.1.0 (1)",
        timeoutSeconds = 20,
        primaryRetryMinutes = 10,
    )

    @Test
    fun sourceAndFeedsRoundTrip() {
        assertTrue(store.setSource(source()))
        assertFalse(store.setSource(source()))
        assertEquals(source(), store.source())
        store.saveLast(StoredFeed(11, byteArrayOf(1, 2, 3), "\"e1\"", 100))
        store.saveWorking(StoredFeed(11, byteArrayOf(4), null, 200, endpoint = "de-1/trojan-ws"))
        val last = store.last(11)!!
        assertArrayEquals(byteArrayOf(1, 2, 3), last.body)
        assertEquals("\"e1\"", last.etag)
        assertNull(last.endpoint)
        val w = store.working(11)!!
        assertEquals("de-1/trojan-ws", w.endpoint)
        assertNull(w.etag)
    }

    @Test
    fun secretsDoNotReachTheLog() {
        store.setSource(source())
        assertFalse(source().toString().contains("devtok"))
        assertTrue(log.none { it.second.contains("devtok") || it.second.contains("example") })
    }

    @Test
    fun anotherDeviceDropsTheFeeds() {
        store.setSource(source(11))
        store.saveLast(StoredFeed(11, byteArrayOf(1), null, 1))
        store.saveWorking(StoredFeed(11, byteArrayOf(1), null, 1, "a/b"))
        store.setSource(source(21))
        assertNull(store.last(21))
        assertNull(store.working(21))
        assertTrue(log.any { it.first == "warn" && it.second.contains("previous device") })
    }

    @Test
    fun feedOfAnotherDeviceIsRemoved() {
        store.saveLast(StoredFeed(11, byteArrayOf(1), null, 1))
        assertNull(store.last(21))
        assertFalse(FeedStore.LAST in secrets.data)
        assertTrue(log.any { it.first == "warn" && it.second.contains("another device") })
    }

    @Test
    fun unreadableAndDamagedRecordsAreRemovedWithAReason() {
        store.setSource(source())
        secrets.unreadable += FeedStore.SOURCE
        assertNull(store.source())
        assertFalse(FeedStore.SOURCE in secrets.data)
        secrets.data[FeedStore.LAST] = "{not json".toByteArray()
        assertNull(store.last(null))
        assertFalse(FeedStore.LAST in secrets.data)
        assertEquals(2, log.count { it.first == "error" })
    }

    @Test
    fun clearRemovesEverything() {
        store.setSource(source())
        store.saveLast(StoredFeed(11, byteArrayOf(1), null, 1))
        store.clear()
        assertTrue(secrets.data.isEmpty())
    }

    @Test
    fun sourceValuesAreChecked() {
        try {
            source().copy(timeoutSeconds = 0)
            throw AssertionError("timeout 0 accepted")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("timeoutSeconds"))
        }
    }
}
