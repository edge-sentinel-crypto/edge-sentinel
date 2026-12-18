package com.bp22intel.edgesentinel.detection.tower

import android.content.Context
import android.net.Uri
import com.bp22intel.edgesentinel.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.LocalDate
import java.util.Base64

/** SAF manifest + gzip. A supplied signature is mandatory to verify, never silently ignored. */
class OfflineTowerPackImporter(
    private val context: Context,
    private val manager: TowerDatabaseManager,
    private val trustedKeys: Map<String, PublicKey> = context.resources.getStringArray(R.array.tower_pack_keys).associate {
        val (id, spki) = it.split(':', limit = 2)
        id to KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(spki)))
    }
) {
    suspend fun importPack(manifest: Uri, gzip: Uri, requireSignature: Boolean = false): Int = withContext(Dispatchers.IO) {
        val json = requireNotNull(context.contentResolver.openInputStream(manifest)).use { input ->
            val bytes = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                require(bytes.size() + n <= 65536) { "Manifest too large" }
                bytes.write(buffer, 0, n)
            }
            JSONObject(bytes.toString("UTF-8"))
        }
        require(json.getInt("schema") == 1)
        val version = json.getLong("generation").also { require(it > 0) }
        val iso = json.getString("iso2").also { require(it.matches(Regex("[A-Z]{2}"))) }
        val date = LocalDate.parse(json.getString("data_date")).toString()
        val sha = json.getString("sha256").lowercase().also { require(it.matches(Regex("[0-9a-f]{64}"))) }
        val size = json.getLong("bytes").also { require(it in 1..536870912L) }
        val rows = json.getInt("rows").also { require(it in 1..20_000_000) }
        val mccRows = json.getJSONObject("mcc_rows")
        val counts = mccRows.keys().asSequence().associate { code ->
            require(code.matches(Regex("[1-9][0-9]{2}")))
            code.toInt() to mccRows.getInt(code).also { require(it > 0) }
        }.toSortedMap()
        require(counts.isNotEmpty() && counts.size <= 32 && counts.values.sumOf { it.toLong() } == rows.toLong())
        if (requireSignature || json.has("signature") || json.has("key_id")) {
            val key = requireNotNull(trustedKeys[json.getString("key_id")]) { "Unknown signing key" }
            val payload = "1|$iso|$version|$date|$size|$rows|$sha|" + counts.entries.joinToString(",") { "${it.key}:${it.value}" }
            val signature = Base64.getDecoder().decode(json.getString("signature"))
            require(verifySignature(key, payload.toByteArray(), signature)) { "Invalid signature" }
        }
        require(manager.hasEnoughStorage(size + rows * 260L + 64L * 1024 * 1024)) { "Insufficient storage" }
        val file = File.createTempFile("tower_", ".gz", context.cacheDir)
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            requireNotNull(context.contentResolver.openInputStream(gzip)).use { input ->
                file.outputStream().use { output ->
                    val bytes = ByteArray(65536)
                    var total = 0L
                    while (true) {
                        ensureActive()
                        val n = input.read(bytes)
                        if (n < 0) break
                        total += n
                        require(total <= size)
                        digest.update(bytes, 0, n)
                        output.write(bytes, 0, n)
                    }
                    require(total == size)
                }
            }
            require(digest.digest().joinToString("") { "%02x".format(it) } == sha) { "SHA-256 mismatch" }
            val entry = CountryManifestEntry(iso, iso, counts.keys.toList(), "", rows, size, sha, date)
            file.inputStream().use { input ->
                java.util.zip.GZIPInputStream(input).use { manager.importCountry(it, entry, version, counts) }
            }
        } finally { file.delete() }
    }

    companion object {
        internal fun verifySignature(key: PublicKey, payload: ByteArray, signature: ByteArray) =
            Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(payload); verify(signature) }
    }
}
