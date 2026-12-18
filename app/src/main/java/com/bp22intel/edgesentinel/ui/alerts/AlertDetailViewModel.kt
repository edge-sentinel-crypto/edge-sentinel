/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.alerts

import com.bp22intel.edgesentinel.detection.geo.targetIdentity

import com.bp22intel.edgesentinel.fusion.asFusionEvent

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.analysis.AlertAnalysis
import com.bp22intel.edgesentinel.analysis.FilterRecommendation
import com.bp22intel.edgesentinel.analysis.ThreatAnalyst
import com.bp22intel.edgesentinel.data.local.dao.AlertFeedbackDao
import com.bp22intel.edgesentinel.data.local.dao.TrustedNetworkDao
import com.bp22intel.edgesentinel.data.local.entity.AlertFeedbackEntity
import com.bp22intel.edgesentinel.data.local.entity.TrustedNetworkEntity
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.fusion.SensorFusionEngine
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch
import org.json.JSONObject
import javax.inject.Inject

data class AlertDetailUiState(
    val alert: Alert? = null,
    val analysis: AlertAnalysis? = null,
    val filterRecommendation: FilterRecommendation? = null,
    val isLoading: Boolean = true,
    val isAcknowledged: Boolean = false,
    val feedbackGiven: String? = null,  // "FALSE_POSITIVE", "CONFIRMED_THREAT", "UNSURE", or null
    val feedbackConfirmation: String? = null,  // Transient confirmation message
    val towerLatitude: Double? = null,
    val towerLongitude: Double? = null,
    val towerAccuracyMeters: Double? = null,
    val towerReadingCount: Int = 0,
    val towerConfidenceScore: Float = 0f,
    val towerTechniques: String = "",
    val userLatitude: Double? = null,
    val userLongitude: Double? = null
)

@HiltViewModel
class AlertDetailViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val alertRepository: AlertRepository,
    private val threatAnalyst: ThreatAnalyst,
    private val feedbackDao: AlertFeedbackDao,
    private val trustedNetworkDao: TrustedNetworkDao,
    private val sensorFusionEngine: SensorFusionEngine,
    private val towerDatabaseManager: com.bp22intel.edgesentinel.detection.tower.TowerDatabaseManager,
    private val threatGeolocation: com.bp22intel.edgesentinel.detection.geo.ThreatGeolocation,
    private val towerPositionTracker: com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker,
    @dagger.hilt.android.qualifiers.ApplicationContext private val appContext: android.content.Context
) : ViewModel() {

    private val alertId: Long = savedStateHandle["alertId"] ?: 0L

    private val _uiState = MutableStateFlow(AlertDetailUiState())
    val uiState: StateFlow<AlertDetailUiState> = _uiState.asStateFlow()

    init {
        loadAlert()
    }

    private fun loadAlert() {
        viewModelScope.launch {
            val alert = alertRepository.getAlertById(alertId)
            if (alert != null) {
                val (analysis, filterRec) = threatAnalyst.analyzeAlertWithLearning(alert)

                // Check if user already gave feedback on this alert.
                val existingFeedback = feedbackDao.getFeedbackForAlert(alertId)

                // Use the recorded receiver only; never substitute the current phone location.
                val recorded = runCatching { JSONObject(alert.detailsJson) }.getOrNull()
                val userLat = recorded?.optDouble("receiverLatitude")?.takeIf { it in -90.0..90.0 }
                val userLon = recorded?.optDouble("receiverLongitude")?.takeIf { it in -180.0..180.0 }
                val target = alert.targetIdentity()
                val alertMcc = target?.mcc ?: 0
                val alertMnc = target?.mnc ?: 0
                val alertLac = target?.area ?: 0
                val radio = target?.radio ?: "UNKNOWN"
                val alertCid = target?.cid ?: 0L

                var towerLat: Double? = null
                var towerLon: Double? = null
                var towerAccuracy: Double? = null
                var towerReadings = 0
                var towerConfidence = 0f
                var towerTechniques = ""

                // 1) Check persistent estimated positions (from continuous tracker)
                if (alertMcc > 0 && alertCid > 0) {
                    val estimated = towerPositionTracker.getEstimatedPosition(
                        alertMcc, alertMnc, alertLac, alertCid, radio
                    )
                    if (estimated != null) {
                        towerLat = estimated.estimatedLat
                        towerLon = estimated.estimatedLon
                        towerAccuracy = estimated.accuracyMeters
                        towerReadings = estimated.readingCount
                        towerConfidence = estimated.confidenceScore
                        towerTechniques = estimated.techniques
                    }
                }

                // 2) Fallback: run the one-shot geolocation engine
                if (towerLat == null && userLat != null && userLon != null) {
                    try {
                        val geoResults = threatGeolocation.geolocateThreats(
                            alerts = listOf(alert),
                            userLat = userLat,
                            userLng = userLon
                        )
                        val geoResult = geoResults.firstOrNull()
                        if (geoResult != null) {
                            towerLat = geoResult.latitude
                            towerLon = geoResult.longitude
                            towerAccuracy = geoResult.accuracyMeters
                            towerReadings = geoResult.observationCount
                        }
                    } catch (_: Exception) { /* geolocation engine failed */ }
                }

                // 3) Fallback: OpenCelliD DB lookup
                if (towerLat == null && alertMcc > 0 && alertCid > 0) {
                    try {
                        val tower = towerDatabaseManager.lookupTower(alertMcc, alertMnc, alertLac, alertCid, radio)
                        if (tower != null) {
                            towerLat = tower.latitude
                            towerLon = tower.longitude
                        }
                    } catch (_: Exception) { }
                }

                _uiState.value = AlertDetailUiState(
                    alert = alert,
                    analysis = analysis,
                    filterRecommendation = filterRec,
                    isLoading = false,
                    isAcknowledged = alert.acknowledged,
                    feedbackGiven = existingFeedback?.feedback,
                    towerLatitude = towerLat,
                    towerLongitude = towerLon,
                    towerAccuracyMeters = towerAccuracy,
                    towerReadingCount = towerReadings,
                    towerConfidenceScore = towerConfidence,
                    towerTechniques = towerTechniques,
                    userLatitude = userLat,
                    userLongitude = userLon
                )

                // Start observing live position updates for this tower
                if (alertMcc > 0 && alertCid > 0) {
                    observeTowerPositionUpdates(alertMcc, alertMnc, alertLac, alertCid, radio)
                }
            } else {
                _uiState.value = AlertDetailUiState(isLoading = false)
            }
        }
    }

    /** Job for the live tower position observation - cancelled when no longer needed. */
    private var towerObserveJob: Job? = null

    /**
     * Observe live updates to this tower's estimated position.
     * Each new scan cycle that sees this tower will emit a refined estimate.
     * The map marker moves and the accuracy circle shrinks in real-time.
     */
    private fun observeTowerPositionUpdates(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String) {
        towerObserveJob?.cancel()
        towerObserveJob = viewModelScope.launch {
            towerPositionTracker.observeTowerPosition(mcc, mnc, lac, cid, radio)
                .filterNotNull()
                .collectLatest { estimated ->
                    val current = _uiState.value
                    // Only update if position actually changed
                    if (current.towerLatitude != estimated.estimatedLat ||
                        current.towerLongitude != estimated.estimatedLon ||
                        current.towerAccuracyMeters != estimated.accuracyMeters ||
                        current.towerReadingCount != estimated.readingCount
                    ) {
                        _uiState.value = current.copy(
                            towerLatitude = estimated.estimatedLat,
                            towerLongitude = estimated.estimatedLon,
                            towerAccuracyMeters = estimated.accuracyMeters,
                            towerReadingCount = estimated.readingCount,
                            towerConfidenceScore = estimated.confidenceScore,
                            towerTechniques = estimated.techniques
                        )
                    }
                }
        }
    }

    override fun onCleared() {
        super.onCleared()
        towerObserveJob?.cancel()
    }

    fun acknowledgeAlert() {
        viewModelScope.launch {
            alertRepository.acknowledgeAlert(alertId)
            _uiState.value.alert?.let { sensorFusionEngine.dismissDetection(it.asFusionEvent().eventId) }
            _uiState.value = _uiState.value.copy(isAcknowledged = true)
        }
    }

    /**
     * Record user feedback for this alert.
     *
     * @param feedback One of "FALSE_POSITIVE", "CONFIRMED_THREAT", "KNOWN_DEVICE", "UNSURE".
     */
    fun submitFeedback(feedback: String) {
        val alert = _uiState.value.alert ?: return

        viewModelScope.launch {
            val details = try { JSONObject(alert.detailsJson) } catch (_: Exception) { JSONObject() }

            val ssid = details.optString("ssid", "").takeIf { it.isNotEmpty() }
            val bssid = details.optString("bssid", "").takeIf { it.isNotEmpty() }

            val entity = AlertFeedbackEntity(
                alertId = alert.id,
                targetKey = alert.targetKey,
                threatType = alert.threatType.name,
                feedback = feedback,
                cellId = details.optLong("cellId", -1L).takeIf { it > 0 },
                lac = details.optInt("lac", -1).takeIf { it > 0 },
                mcc = details.optInt("mcc", -1).takeIf { it > 0 },
                mnc = details.optInt("mnc", -1).takeIf { it >= 0 },
                bssid = bssid,
                ssid = ssid,
                signalStrength = details.optInt("signalStrength", Int.MIN_VALUE)
                    .takeIf { it != Int.MIN_VALUE },
                latitude = details.optDouble("latitude", Double.NaN)
                    .takeIf { !it.isNaN() },
                longitude = details.optDouble("longitude", Double.NaN)
                    .takeIf { !it.isNaN() },
                timestamp = System.currentTimeMillis(),
                detailsSnapshot = alert.detailsJson
            )

            if (feedbackDao.insertFeedback(entity) < 0) return@launch

            // For KNOWN_DEVICE on WiFi alerts: trust the SSID (all APs broadcasting it)
            val isWifiAlert = ssid != null || bssid != null
            // Feedback alone does not prove the AP's security type or authorize SSID-wide trust.
            val confirmationMsg = when {
                feedback == "FALSE_POSITIVE" && isWifiAlert ->
                    "Got it. Future alerts for this network will be adjusted."
                feedback == "FALSE_POSITIVE" ->
                    "Got it. Future alerts from this tower will be adjusted."
                feedback == "CONFIRMED_THREAT" ->
                    "Confirmed. We'll stay extra alert for this threat type here."
                feedback == "KNOWN_DEVICE" && ssid != null ->
                    "Acknowledged this event. Set AP trust separately in Wi-Fi."
                feedback == "KNOWN_DEVICE" ->
                    "Good catch! This tower is now marked as a known device (booster/femtocell). We'll suppress future alerts for this tower but the detection was correct."
                else -> "Noted. We'll keep monitoring."
            }

            _uiState.value = _uiState.value.copy(
                feedbackGiven = feedback,
                feedbackConfirmation = confirmationMsg
            )

            // Auto-acknowledge this alert + ALL matching alerts for the same tower/network.
            if (feedback == "FALSE_POSITIVE" || feedback == "KNOWN_DEVICE") {
                alertRepository.acknowledgeAlert(alertId)
                _uiState.value = _uiState.value.copy(isAcknowledged = true)

                sensorFusionEngine.dismissDetection(alert.asFusionEvent().eventId)
            }
        }
    }
}
