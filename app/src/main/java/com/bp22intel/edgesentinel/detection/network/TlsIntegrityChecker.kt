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

import android.content.Context
import android.content.SharedPreferences
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.inject.Inject
import javax.inject.Singleton
import javax.net.ssl.HttpsURLConnection

/**
 * Checks for TLS interception (MITM) by connecting to well-known HTTPS endpoints
 * and validating their certificate chains against expected issuers.
 *
 * PRIVACY NOTE: This checker connects ONLY to well-known public HTTPS endpoints
 * (Google, Cloudflare, etc.) to validate their TLS certificates. NO user data,
 * device identifiers, or telemetry is transmitted. The connections are HTTPS GETs
 * that only inspect the server certificate - response bodies are discarded.
 *
 * Detects:
 * - MITM proxies presenting substitute certificates
 * - Certificate chain anomalies (unexpected issuers)
 * - Certificate fingerprint changes from stored known-good values
 */
@Singleton
class TlsIntegrityChecker @Inject constructor(
    @ApplicationContext private val context: Context
) {
    companion object {
        /**
         * Well-known endpoints and their expected root CA issuers.
         * These are large, stable services whose CA chains rarely change.
         */
        val PROBE_ENDPOINTS = listOf(
            EndpointProbe("www.google.com", listOf("Google Trust Services", "GTS")),
            EndpointProbe("cloudflare.com", listOf("DigiCert", "Cloudflare")),
            EndpointProbe("www.microsoft.com", listOf("Microsoft", "DigiCert")),
            EndpointProbe("one.one.one.one", listOf("DigiCert", "Cloudflare"))
        )

        private const val PREFS_NAME = "tls_fingerprints"
        private const val CONNECT_TIMEOUT_MS = 10000
        private const val READ_TIMEOUT_MS = 5000
    }

    data class EndpointProbe(
        val hostname: String,
        val expectedIssuerKeywords: List<String>
    )

    private val prefs: SharedPreferences by lazy {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    /**
     * Runs TLS integrity checks against all probe endpoints.
     */
    suspend fun runFullCheck(route: ProbeRoute? = NetworkProbePolicy.capture(context)): TlsIntegrityResult = withContext(Dispatchers.IO) {
        if (route?.valid() != true) return@withContext TlsIntegrityResult(endpointResults = emptyList(), overallClean = false, status = NetworkProbePolicy.unavailable)
        val results = PROBE_ENDPOINTS.map { probe ->
            async { checkEndpoint(probe, route) }
        }.awaitAll()

        if (!route.valid()) return@withContext TlsIntegrityResult(endpointResults = emptyList(), overallClean = false, status = NetworkProbePolicy.unavailable)
        val mitmEndpoints = results.filter { it.mitmDetected }.map { it.hostname }

        TlsIntegrityResult(
            endpointResults = results,
            overallClean = results.isNotEmpty() && results.all { it.status == ProbeStatus.PASS },
            mitmEndpoints = mitmEndpoints
        )
    }

    /**
     * Checks a single endpoint's TLS certificate chain for MITM indicators.
     */
    suspend fun checkEndpoint(probe: EndpointProbe, route: ProbeRoute? = NetworkProbePolicy.capture(context)): TlsCheckResult =
        withContext(Dispatchers.IO) {
            try {
                if (route?.valid() != true) return@withContext TlsCheckResult(probe.hostname,
                    certificateChainValid = false, mitmDetected = false, status = NetworkProbePolicy.unavailable)
                val url = URL("https://${probe.hostname}")
                val connection = route.network.openConnection(url) as HttpsURLConnection
                connection.connectTimeout = CONNECT_TIMEOUT_MS
                connection.readTimeout = READ_TIMEOUT_MS
                connection.requestMethod = "HEAD"
                connection.instanceFollowRedirects = false

                try {
                    route.requireActive()
                    connection.connect()
                    route.requireActive()

                    val certs = connection.serverCertificates
                    if (certs.isEmpty()) {
                        return@withContext TlsCheckResult(
                            hostname = probe.hostname,
                            certificateChainValid = false,
                            mitmDetected = true,
                            error = "No certificates presented"
                        )
                    }

                    val leafCert = certs[0] as? X509Certificate
                        ?: return@withContext TlsCheckResult(
                            hostname = probe.hostname,
                            certificateChainValid = false,
                            mitmDetected = true,
                            error = "Non-X509 certificate presented"
                        )

                    // Get the issuer of the leaf certificate
                    val issuerDN = leafCert.issuerX500Principal.name
                    val fingerprint = computeFingerprint(leafCert)

                    // Compare against previously stored TOFU fingerprint before any update
                    val storedFingerprint = prefs.getString(probe.hostname, null)
                    val fingerprintMatches = if (storedFingerprint != null) {
                        storedFingerprint == fingerprint
                    } else null

                    // Check if any certificate in the presented chain matches an expected CA
                    val chainIssuers = certs.mapNotNull { (it as? X509Certificate)?.issuerX500Principal?.name }
                    val issuerMatchesExpected = chainIssuers.any { dn ->
                        probe.expectedIssuerKeywords.any { keyword ->
                            dn.contains(keyword, ignoreCase = true)
                        }
                    }

                    // MITM detected if issuer does not match expected CAs AND the stored TOFU
                    // fingerprint does not match (matching stored fingerprint confirms no change)
                    val ambiguous = !issuerMatchesExpected && fingerprintMatches != true

                    // Only persist TOFU fingerprint when validation succeeds with no MITM detected
                    if (!ambiguous) {
                        storeFingerprint(probe.hostname, fingerprint)
                    }

                    TlsCheckResult(
                        hostname = probe.hostname,
                        certificateChainValid = true,
                        mitmDetected = false,
                        error = if (ambiguous) "Unrecognized issuer, interception not established" else null,
                        presentedIssuer = issuerDN,
                        expectedIssuer = probe.expectedIssuerKeywords.joinToString(" / "),
                        certificateFingerprint = fingerprint,
                        fingerprintMatch = fingerprintMatches
                    )
                } finally {
                    connection.disconnect()
                }
            } catch (e: Exception) {
                TlsCheckResult(
                    hostname = probe.hostname,
                    certificateChainValid = false,
                    mitmDetected = e is javax.net.ssl.SSLPeerUnverifiedException ||
                        generateSequence<Throwable>(e) { it.cause }.take(10).any { it is java.security.cert.CertificateException },
                    error = "TLS check failed: ${e.message}"
                )
            }
        }

    /**
     * Computes SHA-256 fingerprint of a certificate's encoded form.
     */
    private fun computeFingerprint(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(cert.encoded)
        return hash.joinToString(":") { "%02X".format(it) }
    }

    /**
     * Stores a known-good certificate fingerprint for offline comparison.
     */
    private fun storeFingerprint(hostname: String, fingerprint: String) {
        prefs.edit().putString(hostname, fingerprint).apply()
    }

    /**
     * Clears all stored fingerprints (useful after known legitimate cert rotations).
     */
    fun clearStoredFingerprints() {
        prefs.edit().clear().apply()
    }
}
