/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.travel

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import android.database.Cursor
import androidx.room.withTransaction
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.EdgeSentinelDatabase
import kotlinx.coroutines.*
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

sealed interface ExportResult {
    data class Success(val uri: Uri, val counts: Map<String, Int>) : ExportResult
    data class Failure(val reason: String) : ExportResult
}

class TravelExporter(private val context: Context, private val database: EdgeSentinelDatabase) {

    companion object {
        private const val AES_KEY_SIZE = 256
        private const val GCM_TAG_LENGTH = 128
        private const val GCM_IV_LENGTH = 12
        private const val PBKDF2_ITERATIONS = 600_000
        private const val SALT_LENGTH = 32
        private const val EXPORT_DIR = "travel_exports"

        /**
         * N9: 4-byte format header "ES" + format version 0x02 + KDF id 0x01
         * (PBKDF2-HMAC-SHA256, 600k iterations, AES-256-GCM). Layout:
         * header(4) || salt(32) || iv(12) || ciphertext+tag.
         */
        val FILE_HEADER: ByteArray = byteArrayOf(0x45, 0x53, 0x02, 0x01)
        private const val TAG = "TravelExporter"

        /** NF2: export query for cell observations; the Room table is `cells` (schema 9.json). */
        internal const val CELLS_EXPORT_SQL =
            "SELECT id, cid, lac_tac, mcc, mnc, signal_strength, network_type, " +
                "latitude, longitude, first_seen, last_seen, times_seen, earfcn, pci " +
                "FROM cells WHERE first_seen >= ? AND last_seen <= ? AND first_seen <= last_seen ORDER BY last_seen DESC,id DESC"
    }

    internal fun deriveKey(passphrase: String, salt: ByteArray): SecretKeySpec {
        val chars = passphrase.toCharArray()
        val spec = PBEKeySpec(chars, salt, PBKDF2_ITERATIONS, AES_KEY_SIZE)
        try {
            val keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).encoded
            return SecretKeySpec(keyBytes, "AES")
        } finally {
            // N9: clear the passphrase copies after key derivation.
            spec.clearPassword()
            chars.fill('\u0000')
        }
    }

    suspend fun exportEncrypted(passphrase: String, includeAllHistory: Boolean = false): ExportResult {
        require(passphrase.isNotBlank()) { "A passphrase is required; plaintext export is not allowed" }
        return withContext(Dispatchers.IO) {
            try {
                WipeInProgress.access {
                    val trip = if (includeAllHistory) null else TravelMode.selectedTrip(context)
                        ?: return@access ExportResult.Failure("No valid trip selected")
                    val now = System.currentTimeMillis()
                    val start = trip?.entryTimestamp ?: Long.MIN_VALUE
                    val end = trip?.exitTimestamp ?: now
                    val dir = File(context.filesDir, EXPORT_DIR).apply { mkdirs() }
                    val temp = File.createTempFile("es_", ".pending", dir)
                    val output = File(dir, "${temp.nameWithoutExtension}.enc")
                    val counts = linkedMapOf<String, Int>()
                    try {
                        val random = SecureRandom()
                        val salt = ByteArray(SALT_LENGTH).also(random::nextBytes)
                        val iv = ByteArray(GCM_IV_LENGTH).also(random::nextBytes)
                        val key = deriveKey(passphrase, salt)
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_LENGTH, iv))
                        cipher.updateAAD(FILE_HEADER)
                        val job = currentCoroutineContext()
                        temp.outputStream().use { file ->
                            file.write(FILE_HEADER + salt + iv)
                            val sink = object : java.io.OutputStream() {
                                var size = 0L
                                override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
                                override fun write(b: ByteArray, off: Int, len: Int) {
                                    size += len
                                    // Some GCM providers buffer decryption until tag verification.
                                    check(size <= 32L * 1024 * 1024) { "Export exceeds verified package limit" }
                                    cipher.update(b, off, len)?.let(file::write)
                                }
                            }
                            val json = android.util.JsonWriter(sink.bufferedWriter())
                            database.withTransaction {
                                val db = database.openHelper.writableDatabase
                                val summary = sortedMapOf<String, Int>()
                                json.beginObject().name("export_version").value(2L)
                                    .name("app_version").value(getAppVersion()).name("schema").value(db.version.toLong())
                                    .name("export_timestamp").value(now).name("export_date").value(java.time.Instant.ofEpochMilli(now).toString())
                                    .name("include_all_history").value(includeAllHistory)
                                    .name("trip_id").value(trip?.tripId).name("from").value(start).name("through").value(end)
                                fun section(name: String, sql: String) {
                                    var count = 0
                                    json.name(name).beginArray()
                                    db.query(sql, arrayOf(start, end)).use { cursor ->
                                        while (cursor.moveToNext()) {
                                            job.ensureActive()
                                            if (name == "alerts") {
                                                val type = cursor.getString(cursor.getColumnIndexOrThrow("threat_type"))
                                                summary[type] = (summary[type] ?: 0) + 1
                                            }
                                            json.beginObject()
                                            for (i in 0 until cursor.columnCount) {
                                                json.name(cursor.getColumnName(i))
                                                when (cursor.getType(i)) {
                                                    Cursor.FIELD_TYPE_NULL -> json.nullValue()
                                                    Cursor.FIELD_TYPE_INTEGER -> json.value(cursor.getLong(i))
                                                    Cursor.FIELD_TYPE_FLOAT -> json.value(cursor.getDouble(i))
                                                    Cursor.FIELD_TYPE_STRING -> json.value(cursor.getString(i))
                                                    else -> error("Unsupported field in $name")
                                                }
                                            }
                                            json.endObject()
                                            count++
                                        }
                                    }
                                    counts[name] = count
                                    json.endArray()
                                }
                                section("alerts", "SELECT * FROM alerts WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp DESC,id DESC")
                                section("scans", "SELECT * FROM scans WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp DESC,id DESC")
                                // A lifetime aggregate spanning the trip boundary is not a trip observation.
                                section("cell_towers", CELLS_EXPORT_SQL)
                                check(summary.values.sum() == counts.getValue("alerts"))
                                json.name("threat_summary").beginObject()
                                summary.forEach { (k, n) -> json.name(k).value(n.toLong()) }
                                json.endObject().name("counts").beginObject()
                                counts.forEach { (k, n) -> json.name(k).value(n.toLong()) }
                                json.endObject().endObject()
                                json.flush()
                            }
                            file.write(cipher.doFinal())
                            file.fd.sync()
                        }
                        val verify = Cipher.getInstance("AES/GCM/NoPadding")
                        verify.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_LENGTH, iv))
                        verify.updateAAD(FILE_HEADER)
                        java.io.DataInputStream(temp.inputStream()).use { input ->
                            val header = FILE_HEADER + salt + iv
                            check(ByteArray(header.size).also(input::readFully).contentEquals(header))
                            val buffer = ByteArray(65536)
                            while (true) {
                                job.ensureActive()
                                val n = input.read(buffer)
                                if (n < 0) break
                                verify.update(buffer, 0, n)?.fill(0)
                            }
                            verify.doFinal().fill(0)
                        }
                        java.nio.file.Files.move(temp.toPath(), output.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE)
                        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", output)
                        ExportResult.Success(uri, counts)
                    } catch (e: Exception) {
                        output.delete()
                        throw e
                    } finally { temp.delete() }
                }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { ExportResult.Failure("Required section or archive verification failed (${e.javaClass.simpleName})") }
        }
    }

    fun createShareIntent(uri: Uri, encrypted: Boolean): Intent {
        return Intent(Intent.ACTION_SEND).apply {
            type = if (encrypted) "application/octet-stream" else "application/json"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Edge Sentinel Travel Data Export")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun encrypt(data: ByteArray, passphrase: String): ByteArray {
        val random = SecureRandom()

        // Generate salt for key derivation
        val salt = ByteArray(SALT_LENGTH)
        random.nextBytes(salt)

        // Derive key from passphrase using PBKDF2
        val secretKey = deriveKey(passphrase, salt)

        // Generate IV for GCM
        val iv = ByteArray(GCM_IV_LENGTH)
        random.nextBytes(iv)

        // Encrypt with AES-256-GCM
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LENGTH, iv))
        cipher.updateAAD(FILE_HEADER) // D5: bind the format header
        val ciphertext = cipher.doFinal(data)

        // Combine: header + salt + iv + ciphertext (includes GCM tag)
        return FILE_HEADER + salt + iv + ciphertext
    }

    fun decrypt(encryptedData: ByteArray, passphrase: String): ByteArray {
        val h = FILE_HEADER.size
        val minLength = h + SALT_LENGTH + GCM_IV_LENGTH + (GCM_TAG_LENGTH / 8)
        require(encryptedData.size >= minLength) { "Encrypted data too short" }
        // N9: reject unknown formats / versions before any KDF work.
        require(encryptedData.copyOfRange(0, h).contentEquals(FILE_HEADER)) {
            "Unsupported export format or version"
        }

        val salt = encryptedData.copyOfRange(h, h + SALT_LENGTH)
        val iv = encryptedData.copyOfRange(h + SALT_LENGTH, h + SALT_LENGTH + GCM_IV_LENGTH)
        val ciphertext = encryptedData.copyOfRange(h + SALT_LENGTH + GCM_IV_LENGTH, encryptedData.size)

        val secretKey = deriveKey(passphrase, salt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LENGTH, iv))
        cipher.updateAAD(encryptedData, 0, h) // D5: header is authenticated
        return cipher.doFinal(ciphertext)
    }

    private fun getAppVersion(): String {
        return try {
            val pInfo = context.packageManager.getPackageInfo(context.packageName, 0)
            pInfo.versionName ?: "unknown"
        } catch (_: Exception) {
            "unknown"
        }
    }
}
