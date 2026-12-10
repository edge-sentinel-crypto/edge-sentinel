/*
 * Edge Sentinel — Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.tower

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

data class MirrorManifest(
    val schema: Int,
    val generated: String,
    val source: String,
    val licenseUrl: String,
    val baseUrl: String,
    val countries: List<CountryManifestEntry>
)

data class CountryManifestEntry(
    val iso2: String,
    val name: String,
    val mccs: List<Int>,
    val file: String,
    val rows: Int,
    val bytes: Long,
    val sha256: String,
    val dataDate: String
)

sealed class MirrorDownloadResult {
    data class Success(val tempFile: File, val entry: CountryManifestEntry) : MirrorDownloadResult()
    data class Failure(val message: String, val isSha256Mismatch: Boolean = false) : MirrorDownloadResult()
}

interface MirrorClient {
    suspend fun getManifest(forceRefresh: Boolean = false): Result<MirrorManifest>
    suspend fun downloadCountry(entry: CountryManifestEntry, cacheDir: File): MirrorDownloadResult
}

@Singleton
open class DefaultMirrorClient @Inject constructor() : MirrorClient {

    companion object {
        const val MANIFEST_URL =
            "https://github.com/edge-sentinel-crypto/edge-sentinel/releases/download/tower-data/manifest.json"
        const val CONNECT_TIMEOUT_MS = 30_000
        const val READ_TIMEOUT_MS = 120_000
        const val MAX_MANIFEST_BYTES = 5L * 1024 * 1024
        const val DEFAULT_MAX_COUNTRY_BYTES = 250L * 1024 * 1024
        const val MAX_RETRY_ATTEMPTS = 3
        private val RETRYABLE_HTTP_CODES = setOf(502, 503, 504)
    }

    private var cachedManifest: MirrorManifest? = null

    @Volatile
    var lastRawManifestJson: String? = null
        private set

    override suspend fun getManifest(forceRefresh: Boolean): Result<MirrorManifest> =
        withContext(Dispatchers.IO) {
            if (!forceRefresh && cachedManifest != null) {
                return@withContext Result.success(cachedManifest!!)
            }

            var lastError: Exception? = null
            for (attempt in 1..MAX_RETRY_ATTEMPTS) {
                var connection: HttpURLConnection? = null
                try {
                    connection = openConnectionWithRedirects(MANIFEST_URL)
                    val body = readBoundedText(connection, MAX_MANIFEST_BYTES)
                    val manifest = ManifestParser.parse(body)
                    cachedManifest = manifest
                    lastRawManifestJson = body
                    return@withContext Result.success(manifest)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: TransientHttpException) {
                    lastError = e
                    if (attempt < MAX_RETRY_ATTEMPTS) {
                        delay(500L * attempt * attempt)
                    }
                } catch (e: IOException) {
                    lastError = e
                    if (attempt < MAX_RETRY_ATTEMPTS) {
                        delay(500L * attempt * attempt)
                    }
                } catch (e: Exception) {
                    lastError = e
                    break
                } finally {
                    connection?.disconnect()
                }
            }

            if (!forceRefresh && cachedManifest != null) {
                Result.success(cachedManifest!!)
            } else {
                Result.failure(lastError ?: IOException("Failed to fetch mirror manifest"))
            }
        }

    override suspend fun downloadCountry(
        entry: CountryManifestEntry,
        cacheDir: File
    ): MirrorDownloadResult = withContext(Dispatchers.IO) {
        val manifest = cachedManifest ?: getManifest().getOrNull()
        val baseUrl = manifest?.baseUrl
            ?: "https://github.com/edge-sentinel-crypto/edge-sentinel/releases/download/tower-data/"
        val fileUrl = if (baseUrl.endsWith("/")) baseUrl + entry.file else "$baseUrl/${entry.file}"
        val maxAllowedBytes = if (entry.bytes > 0L) {
            maxOf(entry.bytes * 2L, 1024L * 1024L)
        } else {
            DEFAULT_MAX_COUNTRY_BYTES
        }

        var lastError: Exception? = null
        for (attempt in 1..MAX_RETRY_ATTEMPTS) {
            var connection: HttpURLConnection? = null
            var tempFile: File? = null
            try {
                connection = openConnectionWithRedirects(fileUrl)
                tempFile = File.createTempFile("tower_${entry.iso2}_", ".csv.gz", cacheDir)
                val digest = MessageDigest.getInstance("SHA-256")
                var bytesWritten = 0L

                connection.inputStream.use { input ->
                    FileOutputStream(tempFile).use { output ->
                        val buffer = ByteArray(65536)
                        var bytesRead: Int
                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            bytesWritten += bytesRead
                            if (bytesWritten > maxAllowedBytes) {
                                throw IOException("Download exceeded maximum allowed size ($maxAllowedBytes bytes)")
                            }
                            output.write(buffer, 0, bytesRead)
                            digest.update(buffer, 0, bytesRead)
                        }
                        output.flush()
                    }
                }

                if (entry.bytes > 0L && bytesWritten != entry.bytes) {
                    tempFile.delete()
                    throw IOException("Incomplete download for ${entry.name}: expected ${entry.bytes} bytes, got $bytesWritten")
                }

                val computedSha256 = digest.digest().joinToString("") { "%02x".format(it) }
                if (!computedSha256.equals(entry.sha256, ignoreCase = true)) {
                    tempFile.delete()
                    return@withContext MirrorDownloadResult.Failure(
                        "SHA-256 mismatch for ${entry.name}: expected ${entry.sha256}, got $computedSha256",
                        isSha256Mismatch = true
                    )
                }

                return@withContext MirrorDownloadResult.Success(tempFile, entry)
            } catch (e: CancellationException) {
                tempFile?.delete()
                throw e
            } catch (e: TransientHttpException) {
                tempFile?.delete()
                lastError = e
                if (attempt < MAX_RETRY_ATTEMPTS) {
                    delay(500L * attempt * attempt)
                }
            } catch (e: IOException) {
                tempFile?.delete()
                lastError = e
                if (attempt < MAX_RETRY_ATTEMPTS) {
                    delay(500L * attempt * attempt)
                }
            } catch (e: Exception) {
                tempFile?.delete()
                return@withContext MirrorDownloadResult.Failure(
                    "Network error downloading ${entry.name}: ${e.message ?: "unknown"}"
                )
            } finally {
                connection?.disconnect()
            }
        }

        MirrorDownloadResult.Failure(
            "Network error downloading ${entry.name}: ${lastError?.message ?: "unknown"}"
        )
    }

    private fun readBoundedText(connection: HttpURLConnection, maxBytes: Long): String {
        val baos = ByteArrayOutputStream()
        connection.inputStream.use { input ->
            val buffer = ByteArray(8192)
            var total = 0L
            var read: Int
            while (input.read(buffer).also { read = it } != -1) {
                total += read
                if (total > maxBytes) {
                    throw IOException("Manifest exceeded maximum allowed size ($maxBytes bytes)")
                }
                baos.write(buffer, 0, read)
            }
        }
        return baos.toString(Charsets.UTF_8.name())
    }

    private class TransientHttpException(message: String) : IOException(message)

    private fun openConnectionWithRedirects(urlString: String): HttpURLConnection {
        var currentUrl = urlString
        var redirects = 0
        while (redirects < 10) {
            if (!currentUrl.startsWith("https://", ignoreCase = true)) {
                throw IOException("Refusing non-HTTPS connection: $currentUrl")
            }
            val url = URL(currentUrl)
            val conn = url.openConnection() as HttpURLConnection
            var handoff = false
            try {
                conn.connectTimeout = CONNECT_TIMEOUT_MS
                conn.readTimeout = READ_TIMEOUT_MS
                conn.requestMethod = "GET"
                conn.setRequestProperty("User-Agent", "EdgeSentinel/2.0")
                conn.instanceFollowRedirects = false

                val status = conn.responseCode
                if (status in 300..399) {
                    val location = conn.getHeaderField("Location")
                        ?: throw IOException("HTTP $status redirect without Location header")
                    val resolved = if (location.startsWith("https://", ignoreCase = true) ||
                        location.startsWith("http://", ignoreCase = true)
                    ) {
                        location
                    } else {
                        URL(url, location).toString()
                    }
                    if (!resolved.startsWith("https://", ignoreCase = true)) {
                        throw IOException("Refusing insecure redirect to non-HTTPS URL")
                    }
                    currentUrl = resolved
                    redirects++
                } else if (status in 200..299) {
                    handoff = true
                    return conn
                } else if (status in RETRYABLE_HTTP_CODES) {
                    throw TransientHttpException("HTTP $status transient error from $currentUrl")
                } else {
                    throw IOException("HTTP $status error from $currentUrl")
                }
            } finally {
                if (!handoff) {
                    conn.disconnect()
                }
            }
        }
        throw IOException("Too many redirects: $redirects")
    }
}

object ManifestParser {
    fun parse(jsonStr: String): MirrorManifest {
        val parser = JsonParser(jsonStr)
        val root = parser.parseObject()
        val schema = (root["schema"] as? Number)?.toInt() ?: 1
        val generated = root["generated"] as? String ?: ""
        val source = root["source"] as? String ?: ""
        val licenseUrl = root["license_url"] as? String ?: ""
        val baseUrl = root["base_url"] as? String ?: ""

        @Suppress("UNCHECKED_CAST")
        val countryList = (root["countries"] as? List<Map<String, Any?>>) ?: emptyList()
        val countries = countryList.map { c ->
            val mccsList = (c["mccs"] as? List<*>)?.mapNotNull { (it as? Number)?.toInt() } ?: emptyList()
            CountryManifestEntry(
                iso2 = c["iso2"] as? String ?: "",
                name = c["name"] as? String ?: "",
                mccs = mccsList,
                file = c["file"] as? String ?: "",
                rows = (c["rows"] as? Number)?.toInt() ?: 0,
                bytes = (c["bytes"] as? Number)?.toLong() ?: 0L,
                sha256 = c["sha256"] as? String ?: "",
                dataDate = c["data_date"] as? String ?: ""
            )
        }

        return MirrorManifest(
            schema = schema,
            generated = generated,
            source = source,
            licenseUrl = licenseUrl,
            baseUrl = baseUrl,
            countries = countries
        )
    }

    private class JsonParser(private val jsonStr: String) {
        private var pos = 0
        private val len = jsonStr.length

        private fun skipWhitespace() {
            while (pos < len && jsonStr[pos].isWhitespace()) pos++
        }

        fun parseString(): String {
            skipWhitespace()
            if (pos >= len || jsonStr[pos] != '"') throw IllegalArgumentException("Expected '\"' at $pos")
            pos++
            val sb = StringBuilder()
            while (pos < len) {
                val c = jsonStr[pos++]
                if (c == '"') return sb.toString()
                if (c == '\\' && pos < len) {
                    val esc = jsonStr[pos++]
                    when (esc) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000c')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > len) {
                                throw IllegalArgumentException("Truncated unicode escape at $pos")
                            }
                            val hex = jsonStr.substring(pos, pos + 4)
                            pos += 4
                            val codePoint = hex.toIntOrNull(16)
                                ?: throw IllegalArgumentException("Invalid unicode escape '\\u$hex'")
                            sb.append(codePoint.toChar())
                        }
                        else -> sb.append(esc)
                    }
                } else {
                    sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        fun parseNumber(): Number {
            skipWhitespace()
            val start = pos
            if (pos < len && (jsonStr[pos] == '-' || jsonStr[pos] == '+')) pos++
            while (pos < len && (jsonStr[pos].isDigit() || jsonStr[pos] == '.' || jsonStr[pos] == 'e' || jsonStr[pos] == 'E' || jsonStr[pos] == '+' || jsonStr[pos] == '-')) {
                pos++
            }
            val numStr = jsonStr.substring(start, pos)
            return if (numStr.contains('.') || numStr.contains('e') || numStr.contains('E')) {
                numStr.toDouble()
            } else {
                numStr.toLong()
            }
        }

        fun parseValue(): Any? {
            skipWhitespace()
            if (pos >= len) return null
            return when (jsonStr[pos]) {
                '"' -> parseString()
                '{' -> parseObject()
                '[' -> parseArray()
                't', 'f' -> {
                    if (jsonStr.startsWith("true", pos)) { pos += 4; true }
                    else if (jsonStr.startsWith("false", pos)) { pos += 5; false }
                    else throw IllegalArgumentException("Unexpected token at $pos")
                }
                'n' -> {
                    if (jsonStr.startsWith("null", pos)) { pos += 4; null }
                    else throw IllegalArgumentException("Unexpected token at $pos")
                }
                else -> parseNumber()
            }
        }

        fun parseArray(): List<Any?> {
            skipWhitespace()
            if (pos >= len || jsonStr[pos] != '[') {
                throw IllegalArgumentException("Expected '[' at $pos")
            }
            pos++ // skip '['
            val list = mutableListOf<Any?>()
            skipWhitespace()
            if (pos < len && jsonStr[pos] == ']') {
                pos++
                return list
            }
            while (pos < len) {
                list.add(parseValue())
                skipWhitespace()
                if (pos < len && jsonStr[pos] == ',') {
                    pos++
                } else if (pos < len && jsonStr[pos] == ']') {
                    pos++
                    return list
                } else {
                    throw IllegalArgumentException("Expected ',' or ']' in array at $pos")
                }
            }
            throw IllegalArgumentException("Unterminated array")
        }

        fun parseObject(): Map<String, Any?> {
            skipWhitespace()
            if (pos >= len || jsonStr[pos] != '{') {
                throw IllegalArgumentException("Expected '{' at $pos")
            }
            pos++ // skip '{'
            val map = mutableMapOf<String, Any?>()
            skipWhitespace()
            if (pos < len && jsonStr[pos] == '}') {
                pos++
                return map
            }
            while (pos < len) {
                skipWhitespace()
                val key = parseString()
                skipWhitespace()
                if (pos >= len || jsonStr[pos] != ':') {
                    throw IllegalArgumentException("Expected ':' after key '$key' at $pos")
                }
                pos++
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (pos < len && jsonStr[pos] == ',') {
                    pos++
                } else if (pos < len && jsonStr[pos] == '}') {
                    pos++
                    return map
                } else {
                    throw IllegalArgumentException("Expected ',' or '}' in object at $pos")
                }
            }
            throw IllegalArgumentException("Unterminated object")
        }
    }
}
