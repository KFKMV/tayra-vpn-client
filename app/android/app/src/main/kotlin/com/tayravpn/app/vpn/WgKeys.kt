package com.tayravpn.app.vpn

import android.util.Log
import com.tayravpn.core.mobile.Mobile

/**
 * Ключ WireGuard/AmneziaWG устройства (VPN-system docs/04, «Ключ WireGuard приложения»). Пару создаёт служба
 * (X25519, Mobile.newWGPrivateKey), приватный ключ — только в [SecretStore] процесса :vpn и в параметрах запуска ядра;
 * наружу (интерфейсу, панели) — только открытый. В журнал ключи не пишутся.
 */
class WgKeys(private val store: SecretStore) {
    /**
     * Открытый ключ. Ключа нет, он не читается (с записью в журнал) или [rotate] — создаётся и сохраняется новая пара:
     * интерфейс сам сравнит ключ с принятым панелью и пришлёт новый (PUT /v1/devices/{id}/wg-key).
     */
    @Synchronized
    fun publicKey(rotate: Boolean): String {
        if (!rotate) readPrivate()?.let { return Mobile.wgPublicKey(it) }
        val priv = Mobile.newWGPrivateKey()
        store.write(NAME, priv.toByteArray())
        Log.i(TAG, "new wireguard key pair created on the device (${if (rotate) "rotation requested" else "no usable key"})")
        return Mobile.wgPublicKey(priv)
    }

    /**
     * Приватный ключ для ядра (StartOptions.wg_private_key). Ключа нет — "" с записью в журнал: входы WireGuard и
     * AmneziaWG получают статус wg_private_key_missing, остальные работают (docs/07-configuration.md).
     */
    @Synchronized
    fun privateKeyForCore(): String {
        val priv = readPrivate()
        if (priv == null) {
            Log.i(TAG, "no wireguard key on the device yet: wireguard/amneziawg endpoints get wg_private_key_missing")
            return ""
        }
        return priv
    }

    /** Ключ из хранилища; не читается или испорчен — удаляется с записью в журнал (следующий запрос создаст новый). */
    private fun readPrivate(): String? {
        val priv = try {
            store.read(NAME)?.toString(Charsets.UTF_8)
        } catch (e: SecretUnreadable) {
            Log.e(TAG, "wireguard key is not readable and is removed; a new pair will be created: ${e.message}", e)
            store.delete(NAME)
            return null
        } ?: return null
        try {
            Mobile.wgPublicKey(priv)
        } catch (e: Exception) {
            Log.e(TAG, "stored wireguard key is invalid (${coreErrorCode(e.message)}) and is removed")
            store.delete(NAME)
            return null
        }
        return priv
    }

    private companion object {
        const val TAG = "TayraWgKey"
        const val NAME = "wg_private_key"
    }
}
