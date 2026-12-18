/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.service

import com.bp22intel.edgesentinel.sensor.*
import kotlinx.coroutines.flow.combine
import com.bp22intel.edgesentinel.detection.network.actionableTls
import com.bp22intel.edgesentinel.detection.network.NetworkProbePolicy
import com.bp22intel.edgesentinel.detection.network.ProbeStatus

import com.bp22intel.edgesentinel.fusion.asFusionEvent
import com.bp22intel.edgesentinel.fusion.dnsHijackEvent
import com.bp22intel.edgesentinel.fusion.tlsMitmEvent
import com.bp22intel.edgesentinel.fusion.vpnDropEvent

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ServiceInfo
import android.os.BatteryManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import com.bp22intel.edgesentinel.data.local.dao.TrustedNetworkDao
import com.bp22intel.edgesentinel.data.sensor.CellInfoCollector
import com.bp22intel.edgesentinel.data.sensor.TelephonyMonitor
import com.bp22intel.edgesentinel.detection.bluetooth.BleAlertManager
import com.bp22intel.edgesentinel.detection.bluetooth.BleTrackingDetector
import com.bp22intel.edgesentinel.analysis.FalsePositiveFilter
import com.bp22intel.edgesentinel.analysis.SuppressionAction
import com.bp22intel.edgesentinel.detection.engine.ThreatDetectionEngine
import com.bp22intel.edgesentinel.detection.network.CaptivePortalDetector
import com.bp22intel.edgesentinel.detection.network.DnsIntegrityChecker
import com.bp22intel.edgesentinel.detection.network.TlsIntegrityChecker
import com.bp22intel.edgesentinel.detection.network.VpnMonitor
import com.bp22intel.edgesentinel.detection.wifi.WifiMonitor
import com.bp22intel.edgesentinel.detection.wifi.WifiThreatDetector
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.model.Confidence
import com.bp22intel.edgesentinel.domain.model.DetectionResult
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import com.bp22intel.edgesentinel.domain.model.ScanResult
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.domain.repository.CellRepository
import com.bp22intel.edgesentinel.domain.repository.ScanRepository
import com.bp22intel.edgesentinel.notification.NotificationChannels
import com.bp22intel.edgesentinel.sensor.MotionDetector
import com.bp22intel.edgesentinel.sensor.MotionState
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.joinAll
import com.bp22intel.edgesentinel.data.WipeInProgress
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import javax.inject.Inject

@AndroidEntryPoint
class MonitoringService : LifecycleService() {

    @Inject lateinit var policy: MonitoringPolicy
    @Inject lateinit var runner: ScanRunner
    @Inject lateinit var live: LiveStatus
    @Inject lateinit var timeline: DiagnosticTimeline
    @Inject lateinit var nrMonitor: com.bp22intel.edgesentinel.data.sensor.NrMonitor
    @Inject lateinit var telephonyMonitor: TelephonyMonitor
    @Inject lateinit var sensorFusionEngine: com.bp22intel.edgesentinel.fusion.SensorFusionEngine
    @Inject lateinit var motionDetector: MotionDetector
    @Inject lateinit var settingsDataStore: DataStore<Preferences>

    // WiFi detection
    @Inject lateinit var wifiMonitor: WifiMonitor
    @Inject lateinit var wifiThreatDetector: WifiThreatDetector
    @Inject lateinit var trustedNetworkDao: TrustedNetworkDao

    // BLE detection
    @Inject lateinit var bleTrackingDetector: BleTrackingDetector
    @Inject lateinit var bleAlertManager: BleAlertManager

    // Network integrity detection
    @Inject lateinit var dnsIntegrityChecker: DnsIntegrityChecker
    @Inject lateinit var tlsIntegrityChecker: TlsIntegrityChecker
    @Inject lateinit var captivePortalDetector: CaptivePortalDetector
    @Inject lateinit var vpnMonitor: VpnMonitor

    @Inject lateinit var knownTowerDao: com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
    @Inject lateinit var towerPositionTracker: com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker

    private var scanJob: Job? = null
    private var wifiJob: Job? = null
    private var bleJob: Job? = null
    private var networkJob: Job? = null
    /** True between startMonitoring and stopMonitoring for this instance. */
    private var monitoringActive = false
    private lateinit var notificationManager: NotificationManager

    private var statusJob: Job? = null
    private var probe = SensorCoverageState(SensorSource.NETWORK, Coverage.UNAVAILABLE)
    private var generation = 0L

    companion object {
        private const val NOTIFICATION_ID = 1
        private const val ACTION_START = "com.bp22intel.edgesentinel.action.START"
        private const val ACTION_STOP = "com.bp22intel.edgesentinel.action.STOP"

        private val generations = java.util.concurrent.atomic.AtomicLong()
        /**
         * Scope for the stop sequence. It is not tied to the service lifecycle,
         * so the join + flush still completes after onDestroy cancels lifecycleScope.
         */
        private val stopScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        fun start(context: Context) {
            val intent = Intent(context, MonitoringService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, MonitoringService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        /**
         * N3: sends ACTION_STOP and suspends until [isRunning] is false, or until
         * [timeoutMs] passes. Returns true when the service reported stopped.
         * A short grace period lets the stop-time flushToDisk write finish
         * before the caller closes the database.
         */
        suspend fun stopAndAwait(context: Context, timeoutMs: Long): Boolean {
            if (_isRunning.value) {
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) { stop(context) }
            }
            val stopped = kotlinx.coroutines.withTimeoutOrNull(timeoutMs) {
                isRunning.first { !it }
            } != null
            // isRunning turns false only after every job (and the flush) has completed.
            return stopped
        }

        private const val AUTOSTART_PREFS = "monitoring_autostart"
        private const val KEY_AUTOSTART_DISABLED = "auto_start_disabled"

        /**
         * N4: persistent auto-start switch. Panic wipe sets it, so neither
         * MainActivity nor EdgeSentinelApp restarts monitoring after the wipe.
         * Enabling monitoring in Settings clears it.
         */
        fun setAutoStartDisabled(context: Context, disabled: Boolean) {
            if (!disabled) suppressedThisProcess = false
            context.getSharedPreferences(AUTOSTART_PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_AUTOSTART_DISABLED, disabled).apply()
        }

        private const val KEY_PANIC_SUPPRESS = "panic_suppress_next_launch"
        @Volatile private var suppressedThisProcess = false

        /** D1: panic wipe suppresses auto-start for the NEXT launch only. Persisted synchronously on IO before exit. */
        fun markPanicWipeSuppression(context: Context) {
            context.getSharedPreferences(AUTOSTART_PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_PANIC_SUPPRESS, true).commit()
        }

        /**
         * D1: called once from Application.onCreate. Moves the one-shot panic
         * suppression into this process and clears the persisted flag, so the
         * launch after the wipe does not auto-start but later launches do.
         */
        fun consumePanicSuppression(context: Context): Boolean {
            val prefs = context.getSharedPreferences(AUTOSTART_PREFS, Context.MODE_PRIVATE)
            if (!prefs.getBoolean(KEY_PANIC_SUPPRESS, false)) return false
            suppressedThisProcess = true
            prefs.edit().remove(KEY_PANIC_SUPPRESS).apply()
            return true
        }

        /** D1: the user started monitoring (Dashboard). Clears every auto-start block. */
        fun clearAutoStartSuppression(context: Context) {
            suppressedThisProcess = false
            context.getSharedPreferences(AUTOSTART_PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_AUTOSTART_DISABLED, false).remove(KEY_PANIC_SUPPRESS).apply()
        }

        fun isAutoStartDisabled(context: Context): Boolean {
            if (suppressedThisProcess) return true
            val prefs = try {
                context.getSharedPreferences(AUTOSTART_PREFS, Context.MODE_PRIVATE)
            } catch (_: Throwable) { null }
            return prefs?.getBoolean(KEY_AUTOSTART_DISABLED, false) == true ||
                   prefs?.getBoolean(KEY_PANIC_SUPPRESS, false) == true
        }

        fun resetForTests() {
            suppressedThisProcess = false
        }
    }

    internal var stopSelfCalled = false
    internal var testContext: Context? = null

    override fun getSharedPreferences(name: String, mode: Int): SharedPreferences {
        testContext?.let { return it.getSharedPreferences(name, mode) }
        return super.getSharedPreferences(name, mode)
    }

    internal fun performStopSelf() {
        stopSelfCalled = true
        try {
            stopSelf()
        } catch (_: Throwable) {}
    }

    override fun onCreate() {
        super.onCreate()
        notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // V4: when the system restarts MonitoringService with a null intent (START_STICKY),
        // honor the post-wipe auto-start suppression so monitoring does not restart.
        if (intent?.action != ACTION_STOP && isAutoStartDisabled(this)) {
            performStopSelf()
            return START_NOT_STICKY
        }

        try {
            super.onStartCommand(intent, flags, startId)
        } catch (_: Throwable) {}

        when (intent?.action) {
            ACTION_STOP -> {
                stopMonitoring()
                stopForeground(STOP_FOREGROUND_REMOVE)
                performStopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val foregroundType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                } else {
                    0
                }
                try {
                    ServiceCompat.startForeground(
                        this,
                        NOTIFICATION_ID,
                        buildStatusNotification(StatusSnapshot(coverageSummary = "Starting checks")),
                        foregroundType
                    )
                } catch (e: SecurityException) {
                    policy.startDenied()
                    Log.e("MonitoringService", "Foreground service permission denied: ${e.message}", e)
                    performStopSelf()
                    return START_NOT_STICKY
                } catch (e: Exception) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                        e is ForegroundServiceStartNotAllowedException
                    ) {
                        policy.startDenied()
                        Log.w("MonitoringService", "Foreground service start not allowed: ${e.message}")
                        performStopSelf()
                        return START_NOT_STICKY
                    }
                    throw e
                }
                lifecycleScope.launch {
                    if (policy.allowed() && policy.permitted()) startMonitoring() else stopSelf()
                }
            }
        }

        return START_STICKY
    }

    override fun onDestroy() {
        stopMonitoring()
        super.onDestroy()
    }

    private fun startMonitoring() {
        // Panic wipe in progress: never start writers again in this process.
        if (WipeInProgress.isActive) { stopSelf(); return }
        if (monitoringActive) return
        generation = generations.incrementAndGet()
        live.running(true)
        monitoringActive = true
        _isRunning.value = true
        runCatching { telephonyMonitor.start() }
        runCatching { nrMonitor.start() }
        motionDetector.start()

        // Cellular scan loop
        scanJob = lifecycleScope.launch {
            while (isActive) {
                if (WipeInProgress.panicActive || MonitoringService.isAutoStartDisabled(applicationContext)) break
                runner.run()
                waitInterval(false)
            }
        }
        statusJob = lifecycleScope.launch {
            launch {
                combine(live.status, FieldPolicy.redact) { snapshot, _ -> snapshot }.collect { snapshot ->
                    try { notificationManager.notify(NOTIFICATION_ID, buildStatusNotification(snapshot)) }
                    catch (_: SecurityException) { timeline.record(Diagnostic.NOTIFICATION_ERROR) }
                }
            }
            while (isActive) {
                val elapsed = android.os.SystemClock.elapsedRealtime()
                val nr = nrMonitor.freshMode().name
                val diag = com.bp22intel.edgesentinel.detection.detectors.DiagBasedDetector.lastReceived
                live.update(wifiMonitor.coverage, bleTrackingDetector.coverage, motionDetector.coverage,
                    if (FieldPolicy.quiet.value) SensorCoverageState(SensorSource.NETWORK, Coverage.DISABLED) else probe,
                    SensorCoverageState(SensorSource.NR, if (nr == "UNKNOWN") Coverage.UNAVAILABLE else Coverage.ACTIVE,
                        reason = nr, receivedElapsedMs = elapsed),
                    SensorCoverageState(SensorSource.DIAG, if (diag == null) Coverage.UNAVAILABLE else Coverage.ACTIVE,
                        receivedElapsedMs = diag), SensorCoverageState(SensorSource.TYPE_ZERO_SMS, Coverage.UNAVAILABLE, "Unsupported"))
                delay(10_000)
            }
        }
        startWifiMonitoring()
        startBleMonitoring()
        startNetworkMonitoring()
    }

    private suspend fun waitInterval(network: Boolean) {
        val start = android.os.SystemClock.elapsedRealtime()
        val quiet = FieldPolicy.quiet.value
        while (true) {
            val profile = FieldPolicy.activeProfile(this)
            val ms = when {
                network && quiet != FieldPolicy.quiet.value -> return
                network -> profile.probeMs
                profile != ScanProfile.BALANCED -> profile.scanMs
                System.currentTimeMillis() - runner.lastAlertTimestamp in 0..300_000L -> 15_000L
                motionDetector.isMoving -> 30_000L
                else -> profile.scanMs
            }
            val left = ms - (android.os.SystemClock.elapsedRealtime() - start)
            if (left <= 0) return
            delay(minOf(left, 10_000L))
        }
    }

    private fun stopMonitoring() {
        if (!monitoringActive) return
        monitoringActive = false
        live.running(false)
        val stoppedGeneration = generation
        val jobs = listOfNotNull(scanJob, wifiJob, bleJob, networkJob, statusJob)
        jobs.forEach { it.cancel() }
        scanJob = null
        wifiJob = null
        bleJob = null
        networkJob = null
        // Defect 1: report "stopped" only after every writer job has completed
        // and the flush (skipped during a panic wipe) has finished.
        stopScope.launch {
            try { jobs.joinAll() } catch (_: Exception) {}
            if (!WipeInProgress.isActive) {
                try { WipeInProgress.access { towerPositionTracker.flushToDisk() } } catch (_: Exception) {}
            }
            if (stoppedGeneration == generations.get()) _isRunning.value = false
        }
        runCatching { telephonyMonitor.stop() }
        runCatching { nrMonitor.stop() }
        motionDetector.stop()
        bleTrackingDetector.stopScanning()
        vpnMonitor.stopMonitoring()
        statusJob = null
    }

    // ── WiFi → Sensor Fusion ──────────────────────────────────────────────

    private fun startWifiMonitoring() {
        wifiJob = lifecycleScope.launch {
            wifiMonitor.scanFlow()
                .catch { /* WiFi unavailable - ignore */ }
                .collect { snapshot ->
                    if (WipeInProgress.isActive) return@collect
                    try { WipeInProgress.access {
                    wifiThreatDetector.loadPersistedSightings()
                    val results = wifiThreatDetector.analyzeWithTrustedNetworks(
                        snapshot, snapshot.priorHistory, snapshot.disconnects
                    )
                    wifiThreatDetector.persistSightings() // D2
                    val fusionDetections = results.map { it.asFusionEvent(snapshot) }
                    if (fusionDetections.isNotEmpty()) {
                        sensorFusionEngine.ingestDetections(fusionDetections)
                    }
                    } } catch (_: com.bp22intel.edgesentinel.data.WipeInProgressException) { /* resume next scan */ }
                }
        }
    }

    // ── BLE → Sensor Fusion ───────────────────────────────────────────────

    private fun startBleMonitoring() {
        bleTrackingDetector.startScanning()

        bleJob = lifecycleScope.launch {
            bleAlertManager.activeAlerts.collect { alerts ->
                val fusionDetections = alerts.map { it.asFusionEvent() }
                if (fusionDetections.isNotEmpty()) {
                    sensorFusionEngine.ingestDetections(fusionDetections)
                }
            }
        }
    }

    // ── Network Integrity → Sensor Fusion ─────────────────────────────────

    private fun startNetworkMonitoring() {
        vpnMonitor.startMonitoring()

        networkJob = lifecycleScope.launch {
            while (isActive) {
                performNetworkIntegrityCheck()
                waitInterval(true)
            }
        }
    }

    private suspend fun performNetworkIntegrityCheck() {
        val now = System.currentTimeMillis()
        val detections = mutableListOf<com.bp22intel.edgesentinel.fusion.ActiveDetection>()

        try {
            val route = NetworkProbePolicy.capture(applicationContext)
            val dnsResult = dnsIntegrityChecker.runFullCheck(route)
            if (!dnsResult.overallClean) {
                for (domain in dnsResult.hijackedDomains) {
                    detections.add(dnsHijackEvent(domain, now))
                }
                if (dnsResult.nxdomainHijacked) {
                    detections.add(
                        com.bp22intel.edgesentinel.fusion.ActiveDetection(
                            sensorCategory = com.bp22intel.edgesentinel.domain.model.SensorCategory.NETWORK,
                            detectionType = "DNS_NXDOMAIN_HIJACK",
                            description = "NXDOMAIN hijack detected - failed lookups redirected",
                            score = 0.6,
                            timestamp = now
                        )
                    )
                }
            }

            // TLS integrity
            val tlsResult = tlsIntegrityChecker.runFullCheck(route)
            if (!tlsResult.overallClean) {
                for (endpoint in actionableTls(applicationContext, tlsResult)) {
                    detections.add(tlsMitmEvent(endpoint, now))
                }
            }

            // Captive portal
            val portalResult = captivePortalDetector.runCheck(route)
            if (portalResult.captivePortalDetected && portalResult.jsInjectionDetected) {
                detections.add(
                    com.bp22intel.edgesentinel.fusion.ActiveDetection(
                        sensorCategory = com.bp22intel.edgesentinel.domain.model.SensorCategory.NETWORK,
                        detectionType = "CAPTIVE_PORTAL_INJECT",
                        description = "Captive portal with JavaScript injection detected",
                        score = 0.7,
                        timestamp = now
                    )
                )
            }

            // VPN drop
            val covered = com.bp22intel.edgesentinel.detection.network.NetworkIntegritySnapshot(
                dnsIntegrity = dnsResult, tlsIntegrity = tlsResult, captivePortal = portalResult).hasCoverage
            val valid = route?.valid() == true
            if (!valid) detections.clear()
            val state = when {
                FieldPolicy.quiet.value -> Coverage.DISABLED
                valid && covered -> Coverage.ACTIVE
                else -> Coverage.UNAVAILABLE
            }
            if (state != Coverage.ACTIVE) timeline.record(if (state == Coverage.DISABLED) Diagnostic.PROBES_DISABLED else Diagnostic.PROBE_ERROR)
            probe = SensorCoverageState(SensorSource.NETWORK, state, capturedAtMs = now,
                receivedElapsedMs = android.os.SystemClock.elapsedRealtime())
            live.update(probe)
            val vpnStatus = vpnMonitor.refreshVpnState()
            for (droppedAt in vpnMonitor.consumeDrops()) {
                detections.add(vpnDropEvent(droppedAt))
            }
            if (vpnStatus.bypassLeakDetected) {
                detections.add(
                    com.bp22intel.edgesentinel.fusion.ActiveDetection(
                        sensorCategory = com.bp22intel.edgesentinel.domain.model.SensorCategory.NETWORK,
                        detectionType = "VPN_BYPASS_LEAK",
                        description = "Traffic leaking outside VPN tunnel: ${vpnStatus.leakDetails ?: "unknown"}",
                        score = 0.75,
                        timestamp = now
                    )
                )
            }
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (_: Exception) {
            detections.clear()
            probe = SensorCoverageState(SensorSource.NETWORK, Coverage.UNAVAILABLE)
            timeline.record(Diagnostic.PROBE_ERROR)
        }

        if (detections.isNotEmpty()) {
            sensorFusionEngine.ingestDetections(detections)
        }
    }

    private fun buildStatusNotification(snapshot: StatusSnapshot): Notification =
        NotificationCompat.Builder(this, NotificationChannels.MONITORING)
            .redact(this)
            .setContentTitle("Edge Sentinel: ${snapshot.status}")
            .setContentText("${snapshot.coverageSummary} | ${snapshot.activeAlertCount} open alerts")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true).setOnlyAlertOnce(true).setSilent(true).build()
}
