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

import android.app.NotificationManager
import android.content.Context
import androidx.core.app.NotificationCompat
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import com.bp22intel.edgesentinel.analysis.FalsePositiveFilter
import com.bp22intel.edgesentinel.analysis.SuppressionAction
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.sensor.CellInfoCollector
import com.bp22intel.edgesentinel.detection.engine.ThreatDetectionEngine
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.model.ScanResult
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.domain.repository.CellRepository
import com.bp22intel.edgesentinel.domain.repository.ScanRepository
import com.bp22intel.edgesentinel.fusion.asFusionEvent
import com.bp22intel.edgesentinel.notification.NotificationChannels
import com.bp22intel.edgesentinel.sensor.Coverage
import com.bp22intel.edgesentinel.sensor.MotionDetector
import com.bp22intel.edgesentinel.sensor.MotionState
import com.bp22intel.edgesentinel.sensor.ReceiverFix
import com.bp22intel.edgesentinel.sensor.SensorCoverageState
import com.bp22intel.edgesentinel.sensor.SensorSource
import javax.inject.Inject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

@javax.inject.Singleton
class ScanRunner @Inject constructor(
    @dagger.hilt.android.qualifiers.ApplicationContext private val applicationContext: Context,
    private val cellInfoCollector: CellInfoCollector,
    private val nrMonitor: com.bp22intel.edgesentinel.data.sensor.NrMonitor,
    private val threatDetectionEngine: ThreatDetectionEngine,
    private val falsePositiveFilter: FalsePositiveFilter,
    private val cellRepository: CellRepository,
    private val alertRepository: AlertRepository,
    private val scanRepository: ScanRepository,
    private val sensorFusionEngine: com.bp22intel.edgesentinel.fusion.SensorFusionEngine,
    private val motionDetector: MotionDetector,
    private val settingsDataStore: DataStore<Preferences>,
    private val knownTowerDao: com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao,
    private val towerPositionTracker: com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker,
    private val timeline: DiagnosticTimeline,
    private val live: LiveStatus,
    private val policy: MonitoringPolicy
) {
    @Volatile var lastAlertTimestamp = 0L
        private set
    private val lock = Mutex()
    suspend fun run(manual: Boolean = false, worker: Boolean = false): ThreatLevel? = withContext(Dispatchers.IO) {
        lock.withLock {
            if (WipeInProgress.isActive || (!manual && !policy.allowed()) || (worker && MonitoringService.isRunning.value)) return@withLock null
            try { WipeInProgress.access { scan() } }
            catch (_: com.bp22intel.edgesentinel.data.WipeInProgressException) { null }
        }
    }

    private suspend fun scan(): ThreatLevel? {
        val startTime = System.currentTimeMillis()
        val freshFix = ReceiverFix.recent(applicationContext, startTime)
        val gps = SensorCoverageState(SensorSource.GPS, if (freshFix != null) Coverage.ACTIVE else Coverage.UNAVAILABLE,
            capturedAtMs = freshFix?.timestamp, receivedElapsedMs = freshFix?.let {
                android.os.SystemClock.elapsedRealtime() - (startTime - it.timestamp).coerceAtLeast(0)
            })
        try {
            val currentCells = cellInfoCollector.getCurrentCellInfo()
            check(currentCells.isNotEmpty())
            val history = cellRepository.getAllCells().first()

            // Save observed cells
            val saved = currentCells.map { cell ->
                cell.copy(id = cellRepository.insertOrUpdateCell(cell))
            }

            if (freshFix != null) {
                towerPositionTracker.processScanResults(
                    cells = currentCells,
                    userLat = freshFix.latitude,
                    userLng = freshFix.longitude,
                    receiverAccuracyM = freshFix.accuracyM,
                    fixAtMs = freshFix.timestamp
                )
            }

            // Run threat detection with the user's sensitivity, location, and motion.
            val sensitivity = ScanThreatLevels.readSensitivity(settingsDataStore, applicationContext)
            val motionKnown = motionDetector.motionState.value != MotionState.UNKNOWN
            val outcome = threatDetectionEngine.runScanWithScore(
                cells = currentCells,
                history = history,
                sensitivity = sensitivity,
                latitude = freshFix?.latitude,
                longitude = freshFix?.longitude,
                isMoving = if (motionKnown) motionDetector.isMoving else null,
                receiverAccuracyM = freshFix?.accuracyM,
                servingContext = cellInfoCollector.servingContext().copy(nsa = nrMonitor.freshMode().name.startsWith("NR_NSA"))
            )
            val detectionResults = outcome.results

            // Overall level comes from the ThreatScorer result (0-10 scale,
            // SUSPICIOUS/THREAT thresholds x sensitivity multiplier).
            val scanThreatLevel = ScanThreatLevels.overallLevel(outcome.scoringResult, detectionResults, sensitivity)


            // Save scan result
            val durationMs = System.currentTimeMillis() - startTime
            val scanResult = ScanResult(
                timestamp = startTime,
                cellCount = currentCells.size,
                threatLevel = scanThreatLevel,
                durationMs = durationMs
            )


            // Create alerts for suspicious or threatening results
            for (result in detectionResults) {
                val severity = ScanThreatLevels.alertSeverity(result.score, sensitivity)

                if (severity == ThreatLevel.SUSPICIOUS || severity == ThreatLevel.THREAT) {
                    val raw = buildScanAlert(result, severity, startTime, saved, motionDetector.isMoving,
                        motionDetector.motionState.value.name, knownTowerDao)
                    val alert = if (freshFix == null) raw else raw.copy(detailsJson = org.json.JSONObject(raw.detailsJson)
                        .put("receiverLatitude", freshFix.latitude).put("receiverLongitude", freshFix.longitude)
                        .put("receiverAccuracyM", freshFix.accuracyM).put("fixAt", freshFix.timestamp).toString())
                    val filterResult = falsePositiveFilter.evaluate(alert)
                    if (filterResult.action == SuppressionAction.SUPPRESS) {
                        // Learned suppression - skip this alert entirely.
                        continue
                    }

                    // If REDUCE, lower severity by one level.
                    val finalAlert = if (filterResult.action == SuppressionAction.REDUCE) {
                        val reducedSeverity = when (severity) {
                            ThreatLevel.THREAT -> ThreatLevel.SUSPICIOUS
                            else -> ThreatLevel.CLEAR
                        }
                        if (reducedSeverity == ThreatLevel.CLEAR) continue
                        alert.copy(severity = reducedSeverity)
                    } else {
                        alert
                    }

                    val delivery = persistScanAlert(finalAlert, alertRepository::insertAlert)
                    val inserted = delivery.alert
                    try { showAlertNotification(delivery) } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { timeline.record(Diagnostic.NOTIFICATION_ERROR) }

                    // Track last alert time for adaptive interval logic
                    lastAlertTimestamp = startTime

                    // Feed into sensor fusion engine
                    sensorFusionEngine.ingestDetection(inserted.asFusionEvent((result.score / 10.0).coerceIn(0.0, 1.0)))
                }
            }

            scanRepository.insertScan(scanResult)
            live.scanned(scanThreatLevel, saved.singleOrNull { it.isRegistered }, cellInfoCollector.coverage, gps)
            return scanThreatLevel
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) {
            if (WipeInProgress.isActive) return null
            val cell = cellInfoCollector.coverage
            live.scanned(null, null, if (cell.state == Coverage.ACTIVE) cell.copy(state = Coverage.UNAVAILABLE) else cell, gps)
            try { scanRepository.insertScan(ScanResult(timestamp = startTime, cellCount = 0, threatLevel = null,
                durationMs = System.currentTimeMillis() - startTime)) }
            catch (cancel: CancellationException) { throw cancel }
            catch (_: Exception) { /* Already surfaced as unavailable. */ }
            return null
        }
    }

    private suspend fun showAlertNotification(delivery: ScanNotification) {
        val alert = delivery.alert
        val notificationId = delivery.notificationId

        val title = when (alert.severity) {
            ThreatLevel.THREAT -> "THREAT: ${alert.threatType.name}"
            ThreatLevel.SUSPICIOUS -> "Suspicious: ${alert.threatType.name}"
            ThreatLevel.CLEAR -> return
        }

        val base = when (alert.severity) {
            ThreatLevel.THREAT -> NotificationChannels.CRITICAL
            else -> NotificationChannels.WARNING
        }

        // Deep-link to Alert Detail screen when notification is tapped
        val deepLinkIntent = android.content.Intent(
            android.content.Intent.ACTION_VIEW,
            android.net.Uri.parse(delivery.link),
            applicationContext,
            com.bp22intel.edgesentinel.MainActivity::class.java
        ).apply {
            flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK or
                android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP
        }

        val pendingIntent = android.app.PendingIntent.getActivity(
            applicationContext,
            notificationId,
            deepLinkIntent,
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or
                android.app.PendingIntent.FLAG_IMMUTABLE
        )

        val prefs = settingsDataStore.data.first()
        val sound = prefs[booleanPreferencesKey("notification_sound")] ?: true
        val vibration = prefs[booleanPreferencesKey("notification_vibration")] ?: true
        val channelId = NotificationChannels.delivery(applicationContext, base, sound, vibration)
        val notification = NotificationCompat.Builder(applicationContext, channelId)
            .redact(applicationContext)
            .apply { if (!sound && !vibration) setSilent(true) }
            .setContentTitle(title)
            .setContentText(alert.summary)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setPriority(
                if (alert.severity == ThreatLevel.THREAT) NotificationCompat.PRIORITY_HIGH
                else NotificationCompat.PRIORITY_DEFAULT
            )
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()

        applicationContext.getSystemService(NotificationManager::class.java)
            .notify(delivery.tag, notificationId, notification)
    }
}

internal fun NotificationCompat.Builder.redact(context: Context): NotificationCompat.Builder = apply {
    if (FieldPolicy.redact.value) {
        setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
        setPublicVersion(NotificationCompat.Builder(context, NotificationChannels.MONITORING)
            .setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Private status update")
            .setContentText("Unlock to view").setSilent(true).build())
    } else setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
}
