/*
 * Edge Sentinel - Cellular Threat Detection for Android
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
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.zip.GZIPInputStream
import javax.inject.Inject
import javax.inject.Singleton

sealed class DownloadResult {
    data class Success(val stream: InputStream) : DownloadResult()
    data class Failure(
        val message: String,
        val isRateLimit: Boolean = false,
        val statusCode: Int? = null
    ) : DownloadResult()
}

interface OpenCelliDApi {
    suspend fun download(mcc: Int, token: String): DownloadResult
}

@Singleton
open class DefaultOpenCelliDApi @Inject constructor() : OpenCelliDApi {

    override suspend fun download(mcc: Int, token: String): DownloadResult = withContext(Dispatchers.IO) {
        val encodedToken = URLEncoder.encode(token, "UTF-8")
        var lastFailure: DownloadResult.Failure? = null

        for (attempt in 1..MAX_RETRY_ATTEMPTS) {
            var connection: HttpURLConnection? = null
            var tempFile: File? = null
            try {
                val url = URL("https://opencellid.org/ocid/downloads?token=$encodedToken&type=mcc&file=${mcc}.csv.gz")
                connection = url.openConnection() as HttpURLConnection
                connection.connectTimeout = 30_000
                connection.readTimeout = 120_000
                connection.requestMethod = "GET"
                connection.setRequestProperty("User-Agent", "EdgeSentinel/2.0")

                val responseCode = connection.responseCode
                if (responseCode in RETRYABLE_HTTP_CODES) {
                    lastFailure = DownloadResult.Failure(
                        message = "HTTP $responseCode transient server error",
                        isRateLimit = false,
                        statusCode = responseCode
                    )
                    if (attempt < MAX_RETRY_ATTEMPTS) {
                        delay(500L * attempt * attempt)
                        continue
                    }
                    return@withContext lastFailure
                }

                val stream = if (responseCode in 200..299) {
                    connection.inputStream
                } else {
                    connection.errorStream ?: connection.inputStream
                } ?: return@withContext DownloadResult.Failure(
                    message = "HTTP $responseCode: No response body",
                    isRateLimit = responseCode == 429,
                    statusCode = responseCode
                )

                val buffered = BufferedInputStream(stream, 8192)
                buffered.mark(4)
                val b1 = buffered.read()
                val b2 = buffered.read()
                val isGzip = (b1 == 0x1f && b2 == 0x8b)
                buffered.reset()

                if (!isGzip) {
                    val body = try {
                        errorPreview(buffered)
                    } catch (_: Exception) {
                        ""
                    }
                    val serverMsg = redactToken(parseServerErrorMessage(body), token, encodedToken)
                    val isRate = isRateLimit(responseCode, serverMsg, body)
                    val displayMsg = formatErrorMessage(serverMsg, isRate)
                    return@withContext DownloadResult.Failure(
                        message = displayMsg,
                        isRateLimit = isRate,
                        statusCode = responseCode
                    )
                }

                if (responseCode !in 200..299) {
                    buffered.close()
                    return@withContext DownloadResult.Failure(
                        message = "HTTP $responseCode",
                        isRateLimit = responseCode == 429,
                        statusCode = responseCode
                    )
                }

                // Buffer the entire gzip payload to a temporary file before disconnecting
                // so mid-stream network drops fail before touching Room.
                tempFile = File.createTempFile("ocid_${mcc}_", ".csv.gz")
                buffered.use { input ->
                    FileOutputStream(tempFile).use { output ->
                        val buffer = ByteArray(65536)
                        var bytesRead: Int
                        var total = 0L
                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            total += bytesRead
                            require(total <= 536870912L) { "Compressed country archive too large" }
                            output.write(buffer, 0, bytesRead)
                        }
                        output.flush()
                    }
                }

                // Verify gzip header is readable before handing off stream
                val fileToReturn = tempFile
                val compressed = BufferedInputStream(FileInputStream(fileToReturn))
                val gzipStream = try {
                    GZIPInputStream(compressed)
                } catch (e: Exception) {
                    compressed.close()
                    fileToReturn.delete()
                    throw IOException("Corrupt gzip archive for MCC $mcc: ${e.message}", e)
                }

                tempFile = null // ownership transferred to AutoDeletingInputStream
                return@withContext DownloadResult.Success(AutoDeletingInputStream(gzipStream, fileToReturn))
            } catch (e: CancellationException) {
                tempFile?.delete()
                throw e
            } catch (e: IOException) {
                tempFile?.delete()
                val safeMsg = redactToken(e.message ?: "unknown", token, encodedToken)
                lastFailure = DownloadResult.Failure("Network error: $safeMsg")
                if (attempt < MAX_RETRY_ATTEMPTS) {
                    delay(500L * attempt * attempt)
                }
            } catch (e: Exception) {
                tempFile?.delete()
                val safeMsg = redactToken(e.message ?: "unknown", token, encodedToken)
                return@withContext DownloadResult.Failure("Network error: $safeMsg")
            } finally {
                connection?.disconnect()
            }
        }

        lastFailure ?: DownloadResult.Failure("Network error: unknown")
    }

    private class AutoDeletingInputStream(
        delegate: InputStream,
        private val tempFile: File
    ) : FilterInputStream(delegate) {
        override fun close() {
            try {
                super.close()
            } finally {
                tempFile.delete()
            }
        }
    }

    private fun errorPreview(stream: InputStream): String = stream.use {
        val bytes = ByteArray(8192)
        var offset = 0
        while (offset < bytes.size) {
            val n = it.read(bytes, offset, bytes.size - offset)
            if (n <= 0) break
            offset += n
        }
        String(bytes, 0, offset, Charsets.UTF_8)
    }

    fun parseResponse(responseCode: Int, stream: InputStream): DownloadResult {
        val buffered = BufferedInputStream(stream, 8192)
        buffered.mark(4)
        val b1 = buffered.read()
        val b2 = buffered.read()
        val isGzip = (b1 == 0x1f && b2 == 0x8b)

        if (isGzip) {
            if (responseCode !in 200..299) {
                buffered.close()
                return DownloadResult.Failure(
                    message = "HTTP $responseCode",
                    isRateLimit = responseCode == 429,
                    statusCode = responseCode
                )
            }
            buffered.reset()
            return DownloadResult.Success(GZIPInputStream(buffered))
        }

        // Not gzip -> read as error body
        buffered.reset()
        val body = try {
            errorPreview(buffered)
        } catch (_: Exception) {
            ""
        }

        val serverMsg = parseServerErrorMessage(body)
        val isRate = isRateLimit(responseCode, serverMsg, body)
        val displayMsg = formatErrorMessage(serverMsg, isRate)
        return DownloadResult.Failure(
            message = displayMsg,
            isRateLimit = isRate,
            statusCode = responseCode
        )
    }

    companion object {
        const val MAX_RETRY_ATTEMPTS = 3
        private val RETRYABLE_HTTP_CODES = setOf(502, 503, 504)

        fun redactToken(message: String, token: String, encodedToken: String = token): String {
            var result = message
            if (token.isNotBlank()) {
                result = result.replace(token, "[REDACTED]")
            }
            if (encodedToken.isNotBlank() && encodedToken != token) {
                result = result.replace(encodedToken, "[REDACTED]")
            }
            return result
        }

        fun parseServerErrorMessage(body: String): String {
            val messageRegex = Regex("""\"message\"\s*:\s*\"([^\"]+)\"""", RegexOption.IGNORE_CASE)
            val errorRegex = Regex("""\"error\"\s*:\s*\"([^\"]+)\"""", RegexOption.IGNORE_CASE)
            val descRegex = Regex("""\"description\"\s*:\s*\"([^\"]+)\"""", RegexOption.IGNORE_CASE)
            val match = messageRegex.find(body) ?: errorRegex.find(body) ?: descRegex.find(body)
            if (match != null) {
                return match.groupValues[1]
            }
            val trimmed = body.trim()
            return if (trimmed.isNotEmpty() && trimmed.length < 256) trimmed else "Invalid response from server"
        }

        fun isRateLimit(statusCode: Int?, serverMsg: String, body: String): Boolean {
            if (statusCode == 429) return true
            val combined = "$serverMsg $body".lowercase()
            return combined.contains("rate limit") ||
                    combined.contains("daily limit") ||
                    combined.contains("too many requests") ||
                    combined.contains("quota") ||
                    combined.contains("limit reached") ||
                    combined.contains("limit exceeded")
        }

        fun formatErrorMessage(serverMsg: String, isRateLimit: Boolean): String {
            return if (isRateLimit) {
                val lower = serverMsg.lowercase()
                if (lower.contains("rate limit") || lower.contains("daily limit")) {
                    serverMsg
                } else {
                    "Rate limit reached: $serverMsg"
                }
            } else {
                serverMsg
            }
        }
    }
}
