/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Detects captive portals that may inject surveillance scripts or intercept traffic.
 *
 * PRIVACY NOTE: This detector makes HTTP (not HTTPS) requests to well-known
 * captive portal detection endpoints used by Android and other OSes.
 * NO user data or device identifiers are transmitted. The only data sent is
 * a standard HTTP GET request. Response bodies are inspected locally for
 * JavaScript injection patterns and then discarded.
 *
 * Detects:
 * - Standard captive portals (HTTP 204 check fails)
 * - JavaScript injection in portal pages
 * - Redirect-based portals
 */
@Singleton
class CaptivePortalDetector @Inject constructor(@dagger.hilt.android.qualifiers.ApplicationContext private val context: android.content.Context) {

    companion object {
        /**
         * Well-known captive portal detection URLs.
         * These endpoints return HTTP 204 (No Content) when no portal is present.
         */
        private val PORTAL_CHECK_URLS = listOf(
            "http://connectivitycheck.gstatic.com/generate_204",
            "http://clients3.google.com/generate_204",
            "http://www.gstatic.com/generate_204"
        )

        private const val CONNECT_TIMEOUT_MS = 10000
        private const val READ_TIMEOUT_MS = 5000
    }

    suspend fun runCheck(route: ProbeRoute? = NetworkProbePolicy.capture(context)): CaptivePortalResult = withContext(Dispatchers.IO) {
        fun unavailable() = CaptivePortalResult(captivePortalDetected = false, status = NetworkProbePolicy.unavailable)
        if (route?.valid() != true) return@withContext unavailable()
        val deadline = System.nanoTime() + 15_000_000_000L
        for (url in PORTAL_CHECK_URLS) {
            if (!route.valid() || System.nanoTime() >= deadline) break
            val result = try {
                val connection = route.network.openConnection(URL(url)) as HttpURLConnection
                try {
                    val remaining = ((deadline - System.nanoTime()) / 1_000_000).toInt().coerceAtLeast(1)
                    connection.connectTimeout = minOf(remaining, CONNECT_TIMEOUT_MS)
                    connection.readTimeout = minOf(remaining, READ_TIMEOUT_MS)
                    connection.instanceFollowRedirects = false
                    route.requireActive()
                    val code = connection.responseCode
                    when (code) {
                        204 -> CaptivePortalResult(captivePortalDetected = false, httpStatusCode = code)
                        in 300..399 -> CaptivePortalResult(captivePortalDetected = true,
                            portalUrl = connection.getHeaderField("Location"), httpStatusCode = code)
                        200 -> {
                            // Active content is normal for a login page, not proof of modification.
                            val prefix = connection.inputStream.use { readPortalPrefix(it, deadline) }
                            CaptivePortalResult(captivePortalDetected = true, portalUrl = url,
                                activeContent = prefix.contains("<script", true), httpStatusCode = code)
                        }
                        else -> unavailable()
                    }
                } finally { connection.disconnect() }
            } catch (_: Exception) { unavailable() }
            if (!route.valid()) return@withContext unavailable()
            if (result.status != ProbeStatus.INCONCLUSIVE) return@withContext result
        }
        unavailable()
    }
}

internal fun readPortalPrefix(stream: java.io.InputStream, deadline: Long): String {
    val data = ByteArray(8192)
    var size = 0
    while (size < data.size && System.nanoTime() < deadline) {
        val n = stream.read(data, size, data.size - size)
        if (n <= 0) break
        size += n
    }
    return String(data, 0, size, Charsets.UTF_8)
}
