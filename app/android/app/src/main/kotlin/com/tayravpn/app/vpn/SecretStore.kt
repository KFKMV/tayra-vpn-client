package com.tayravpn.app.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Секреты службы по имени: в приложении — [SecretStore] (зашифровано ключом Keystore), в тестах — память. Отказ
 * хранилища — исключение; секрет есть, но не читается, — [SecretUnreadable].
 */
interface Secrets {
    fun read(name: String): ByteArray?
    fun write(name: String, value: ByteArray)
    fun delete(name: String)
}

/** Секрет есть, но не расшифровывается: ключ Keystore пропал (сброс блокировки экрана и т. п.) или файл испорчен. */
class SecretUnreadable(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Хранилище секретов службы :vpn (docs/03-storage-and-secrets.md): каждый секрет — файл `noBackupFilesDir/vpn/<имя>`,
 * зашифрованный AES-256-GCM ключом Android Keystore (ключ не покидает Keystore, в резервную копию не идёт). Писатель
 * один — служба; имя секрета — ещё и AAD шифра, так файл одного секрета не выдать за другой.
 *
 * Формат файла: версия (1 байт), IV (12 байт, его выбирает Keystore), шифротекст с тегом GCM (128 бит).
 */
class SecretStore(context: Context) : Secrets {
    private val dir = File(context.noBackupFilesDir, "vpn")

    /** null — секрета нет. Не расшифровывается — [SecretUnreadable] (вызывающий пишет в журнал и решает, что дальше). */
    @Synchronized
    override fun read(name: String): ByteArray? {
        val f = File(dir, name)
        if (!f.isFile) return null
        val raw = f.readBytes()
        if (raw.size < 1 + IV_BYTES || raw[0] != VERSION) {
            throw SecretUnreadable("secret $name has an unknown format (${raw.size} bytes)")
        }
        val key = existingKey() ?: throw SecretUnreadable("keystore key $ALIAS is missing: secret $name cannot be decrypted")
        return try {
            val c = Cipher.getInstance(TRANSFORMATION)
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, raw, 1, IV_BYTES))
            c.updateAAD(name.toByteArray())
            c.doFinal(raw, 1 + IV_BYTES, raw.size - 1 - IV_BYTES)
        } catch (e: GeneralSecurityException) {
            throw SecretUnreadable("secret $name cannot be decrypted", e)
        }
    }

    /** Записывает секрет атомарно (временный файл и переименование). Ошибка Keystore или диска — исключение. */
    @Synchronized
    override fun write(name: String, value: ByteArray) {
        val c = Cipher.getInstance(TRANSFORMATION)
        c.init(Cipher.ENCRYPT_MODE, existingKey() ?: newKey())
        c.updateAAD(name.toByteArray())
        val iv = c.iv
        if (iv.size != IV_BYTES) throw GeneralSecurityException("keystore returned a ${iv.size}-byte GCM IV")
        val body = byteArrayOf(VERSION) + iv + c.doFinal(value)
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot create the secret dir")
        val tmp = File(dir, "$name.tmp")
        tmp.writeBytes(body)
        if (!tmp.renameTo(File(dir, name))) throw IOException("cannot replace secret $name")
    }

    /** Удаляет секрет; его не было — ничего. Не удалился — исключение. */
    @Synchronized
    override fun delete(name: String) {
        val f = File(dir, name)
        if (f.exists() && !f.delete()) throw IOException("cannot delete secret $name")
    }

    private fun existingKey(): SecretKey? {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        return (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
    }

    private fun newKey(): SecretKey {
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return g.generateKey()
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "tayra_vpn_secrets"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
