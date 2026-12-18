package com.bp22intel.edgesentinel.data.local

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object SqlCipherKeyManager {
    private const val ALIAS = "edge_sentinel_db_wrap_v1"
    private const val VERSION: Byte = 1
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun file(context: Context) = AtomicFile(File(context.noBackupFilesDir, "db_key.v1"))

    private fun generate(): SecretKey = KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
        init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(false).build())
        generateKey()
    }

    fun load(context: Context, mayCreate: Boolean): ByteArray {
        val wrapped = file(context)
        val aes = Cipher.getInstance("AES/GCM/NoPadding")
        val key = store().getKey(ALIAS, null) as? SecretKey
        val aad = "$ALIAS:$VERSION".toByteArray()
        if (wrapped.baseFile.exists() || File("${wrapped.baseFile}.bak").exists()) {
            val record = wrapped.readFully()
            check(record.size == 61 && record[0] == VERSION) { "Invalid database key metadata" }
            aes.init(Cipher.DECRYPT_MODE, checkNotNull(key), GCMParameterSpec(128, record, 1, 12))
            aes.updateAAD(aad)
            return aes.doFinal(record, 13, 48)
        }
        check(mayCreate) { "Encrypted database key missing" }
        aes.init(Cipher.ENCRYPT_MODE, key ?: generate())
        aes.updateAAD(aad)
        check(aes.iv.size == 12)
        val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val output = wrapped.startWrite()
        try {
            output.write(byteArrayOf(VERSION) + aes.iv + aes.doFinal(secret))
            wrapped.finishWrite(output)
            check(wrapped.baseFile.isFile)
            val dir = android.system.Os.open(context.noBackupFilesDir.path, android.system.OsConstants.O_RDONLY, 0)
            try { android.system.Os.fsync(dir) } finally { android.system.Os.close(dir) }
        } catch (e: Exception) {
            wrapped.failWrite(output)
            secret.fill(0)
            throw e
        }
        return secret
    }

    fun destroy(context: Context) {
        val wrapped = file(context)
        wrapped.delete()
        val keys = store()
        keys.deleteEntry(ALIAS)
        check(!keys.containsAlias(ALIAS) && listOf("", ".new", ".bak").none { File("${wrapped.baseFile}$it").exists() })
    }
}
