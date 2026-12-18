/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.wifi

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.shareIn
import kotlinx.coroutines.flow.retryWhen
import com.bp22intel.edgesentinel.sensor.*

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentLinkedDeque
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Observed WiFi access point with metadata extracted from Android [ScanResult].
 */
data class ObservedAp(
    val bssid: String,
    val ssid: String,
    val signalStrength: Int,
    val frequency: Int,
    val securityType: SecurityType,
    val capabilities: String,
    val timestamp: Long = System.currentTimeMillis()
)

/**
 * Coarse security classification derived from AP capabilities string.
 */
enum class SecurityType(val label: String) {
    OPEN("Open"),
    WEP("WEP"),
    WPA("WPA"),
    WPA2("WPA2"),
    WPA3("WPA3"),
    UNKNOWN("Unknown");

    companion object {
        fun fromCapabilities(caps: String): SecurityType = when {
            caps.contains("SAE", true) || caps.contains("WPA3", true) || caps.contains("OWE", true) -> WPA3
            caps.contains("RSN", true) || caps.contains("WPA2", true) -> WPA2
            caps.contains("WPA", true) -> WPA
            caps.contains("WEP", true) -> WEP
            caps.trim().equals("[ESS]", true) || caps.trim().equals("[WPS][ESS]", true) -> OPEN
            else -> UNKNOWN
        }
    }
}

/**
 * A snapshot of a single WiFi scan.
 */
data class WifiScanSnapshot(
    val accessPoints: List<ObservedAp>,
    val timestamp: Long = System.currentTimeMillis(),
    val priorHistory: List<WifiScanSnapshot> = emptyList(),
    val disconnects: List<Long> = emptyList(),
    val receiverFix: ReceiverFix? = null
)

/**
 * Continuously scans the WiFi environment and maintains a rolling history.
 *
 * Uses [WifiManager.ScanResultsCallback] on API 30+ with a fallback to
 * [BroadcastReceiver] on older devices. Triggers periodic scans and emits
 * results as a [StateFlow].
 *
 * All processing is LOCAL - no data ever leaves the device.
 */
@Singleton
class WifiMonitor internal constructor(private val context: Context, private val elapsedMicros: () -> Long) {
    @Inject constructor(@ApplicationContext context: Context) : this(context, { SystemClock.elapsedRealtimeNanos() / 1000 })

    private val wifiManager: WifiManager by lazy {
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    }

    @Volatile var coverage = SensorCoverageState(SensorSource.WIFI, Coverage.DISABLED)
        private set

    private val _latestScan = MutableStateFlow(WifiScanSnapshot(emptyList()))
    val latestScan: StateFlow<WifiScanSnapshot> = _latestScan.asStateFlow()

    private val _isMonitoring = MutableStateFlow(false)
    val isMonitoring: StateFlow<Boolean> = _isMonitoring.asStateFlow()

    /** Rolling history - keeps the last [MAX_HISTORY_SNAPSHOTS] scan snapshots. */
    private val scanHistory = ConcurrentLinkedDeque<WifiScanSnapshot>()

    companion object {
        private const val SCAN_INTERVAL_MS = 15_000L
        private const val MAX_HISTORY_SNAPSHOTS = 60

        /**
         * Android API 28+ throttles WifiManager.startScan() to 4 scans per 2 minutes
         * for foreground apps. We enforce a minimum gap to stay within budget.
         */
        private const val MIN_FORCE_RESCAN_INTERVAL_MS = 30_000L
    }

    /** Timestamp of the last forced rescan to respect Android throttle limits. */
    @Volatile
    private var lastForceScanTimestamp = 0L

    /**
     * Immediately triggers a new WiFi scan outside the normal periodic interval.
     *
     * Call this when the user has moved to a new location and stale scan results
     * would misrepresent the current WiFi environment.
     *
     * Respects Android API 28+ throttling (4 scans / 2 min foreground) by enforcing
     * a minimum [MIN_FORCE_RESCAN_INTERVAL_MS] gap between forced scans.
     *
     * @return `true` if a scan was actually triggered, `false` if throttled.
     */
    @Synchronized fun forceRescan(): Boolean {
        val now = SystemClock.elapsedRealtime()
        if (lastForceScanTimestamp != 0L && now - lastForceScanTimestamp < MIN_FORCE_RESCAN_INTERVAL_MS) {
            return false // Throttled - too soon since last forced scan
        }
        lastForceScanTimestamp = now
        @Suppress("DEPRECATION")
        return wifiManager.startScan()
    }

    /**
     * Returns an immutable view of the scan history (most recent last).
     */
    private val platformStamps = linkedMapOf<String, Long>()
    private val disconnects = ArrayDeque<Long>()
    private var floorMicros = 0L

    @Synchronized fun resetHistory() {
        scanHistory.clear()
        floorMicros = elapsedMicros()
        coverage = SensorCoverageState(SensorSource.WIFI, if (_isMonitoring.value) Coverage.UNAVAILABLE else Coverage.DISABLED)
        platformStamps.clear()
        disconnects.clear()
        _latestScan.value = WifiScanSnapshot(emptyList())
    }

    @Synchronized private fun recordLoss() {
        if (!wifiManager.isWifiEnabled) return
        val now = System.currentTimeMillis()
        if (now - (disconnects.lastOrNull() ?: 0L) < 1000) return
        disconnects.addLast(now)
        if (disconnects.size > 32) disconnects.removeFirst()
    }

    fun getHistory(): List<WifiScanSnapshot> = scanHistory.toList()

    /**
     * Returns all unique APs observed across the entire history window.
     */
    fun getAllObservedAps(): List<ObservedAp> =
        scanHistory.flatMap { it.accessPoints }
            .distinctBy { it.bssid }

    /**
     * Shares one callback registration while any subscriber is active.
     *
     * On API 30+ registers a [WifiManager.ScanResultsCallback]; on older devices
     * listens for [WifiManager.SCAN_RESULTS_AVAILABLE_ACTION] broadcasts. In both
     * cases active scan requests respect the selected power profile.
     */
    private val shared by lazy {
        collectScans().retryWhen { error, _ ->
            coverage = SensorCoverageState(SensorSource.WIFI,
                if (error is SecurityException) Coverage.DENIED else Coverage.UNAVAILABLE)
            delay(SCAN_INTERVAL_MS)
            true
        }.shareIn(CoroutineScope(SupervisorJob() + Dispatchers.Default), SharingStarted.WhileSubscribed(), 0)
    }
    fun scanFlow(): Flow<WifiScanSnapshot> = shared

    private fun collectScans(): Flow<WifiScanSnapshot> = callbackFlow {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val handles = java.util.concurrent.ConcurrentHashMap.newKeySet<Network>()
        var loss: kotlinx.coroutines.Job? = null
        val listener = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { handles.add(network); loss?.cancel() }
            override fun onLost(network: Network) {
                if (handles.remove(network) && handles.isEmpty()) {
                    loss = launch {
                        delay(2500)
                        if (handles.isEmpty()) recordLoss()
                    }
                }
            }
        }
        val watching = runCatching {
            cm.registerNetworkCallback(NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), listener)
        }.isSuccess
        fun release() {
            if (watching) runCatching { cm.unregisterNetworkCallback(listener) }
            _isMonitoring.value = false
            coverage = SensorCoverageState(SensorSource.WIFI, Coverage.DISABLED)
        }
        _isMonitoring.value = true
        coverage = SensorCoverageState(SensorSource.WIFI, Coverage.UNAVAILABLE, "waiting for results")

        val processScanResults: () -> Unit = {
            @SuppressLint("MissingPermission") // Location permission checked at runtime; handled with SecurityException fallback
            val results = try {
                wifiManager.scanResults.orEmpty()
            } catch (_: SecurityException) {
                coverage = SensorCoverageState(SensorSource.WIFI, Coverage.DENIED)
                emptyList()
            }
            accept(results)?.let { trySend(it) }
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val callback = object : WifiManager.ScanResultsCallback() {
                    override fun onScanResultsAvailable() {
                        processScanResults()
                    }
                }
                val serial = java.util.concurrent.Executors.newSingleThreadExecutor()
                try {
                    wifiManager.registerScanResultsCallback(serial, callback)
                } catch (error: RuntimeException) {
                    serial.shutdownNow()
                    throw error
                }

                // Periodic scan trigger
                val scanJob = launch {
                    while (isActive) {
                        @Suppress("DEPRECATION")
                        forceRescan()
                        com.bp22intel.edgesentinel.service.FieldPolicy.waitForRadio(context, wifi = true)
                    }
                }

                awaitClose {
                    scanJob.cancel()
                    try { wifiManager.unregisterScanResultsCallback(callback) } finally { serial.shutdownNow() }
                }
            } else {
                // Fallback: BroadcastReceiver for API < 30
                val receiver = object : BroadcastReceiver() {
                    override fun onReceive(ctx: Context?, intent: Intent?) {
                        processScanResults()
                    }
                }
                @Suppress("DEPRECATION")
                context.registerReceiver(
                    receiver,
                    IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
                )

                val scanJob = launch {
                    while (isActive) {
                        @Suppress("DEPRECATION")
                        forceRescan()
                        com.bp22intel.edgesentinel.service.FieldPolicy.waitForRadio(context, wifi = true)
                    }
                }

                awaitClose {
                    scanJob.cancel()
                    context.unregisterReceiver(receiver)
                }
            }
        } finally {
            release()
        }
    }

    @Synchronized private fun accept(results: List<ScanResult>): WifiScanSnapshot? {
        val elapsedUs = elapsedMicros()
        val now = System.currentTimeMillis()
        val aps = results.sortedByDescending { it.timestamp }.distinctBy { it.BSSID }.mapNotNull { sr ->
            val age = elapsedUs - sr.timestamp
            if (sr.timestamp <= floorMicros || age !in 0..60_000_000L ||
                (platformStamps[sr.BSSID] ?: 0) >= sr.timestamp) return@mapNotNull null
            platformStamps[sr.BSSID] = sr.timestamp
            if (platformStamps.size > 4096) platformStamps.remove(platformStamps.keys.first())
            ObservedAp(
                bssid = sr.BSSID,
                ssid = sr.SSID.orEmpty(),
                signalStrength = sr.level,
                frequency = sr.frequency,
                securityType = SecurityType.fromCapabilities(sr.capabilities),
                capabilities = sr.capabilities,
                timestamp = now - age / 1000
            )
        }
        if (aps.isEmpty()) return null
        val ts = aps.maxOf { it.timestamp }
        coverage = SensorCoverageState(SensorSource.WIFI, Coverage.ACTIVE, capturedAtMs = ts,
            receivedElapsedMs = elapsedUs / 1000 - (now - ts))
        val snapshot = WifiScanSnapshot(aps, ts, scanHistory.toList(), disconnects.toList(),
            ReceiverFix.recent(context, ts))
        recordSnapshot(snapshot)
        return snapshot
    }

    @Synchronized internal fun recordSnapshot(snapshot: WifiScanSnapshot) {
        // Strip receiver and prior history to keep each entry independent and bounded.
        scanHistory.addLast(WifiScanSnapshot(snapshot.accessPoints, snapshot.timestamp))
        while (scanHistory.size > MAX_HISTORY_SNAPSHOTS) {
            scanHistory.pollFirst()
        }
        _latestScan.value = snapshot
    }
}
