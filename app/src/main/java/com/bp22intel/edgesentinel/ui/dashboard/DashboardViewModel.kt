/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.dashboard

import com.bp22intel.edgesentinel.service.*
import com.bp22intel.edgesentinel.data.local.toDomain
import com.bp22intel.edgesentinel.fusion.asFusionEvent

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.data.sensor.CellInfoCollector
import com.bp22intel.edgesentinel.detection.engine.DemoDataGenerator
import com.bp22intel.edgesentinel.export.AlertExporter
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.model.CellTower
import com.bp22intel.edgesentinel.domain.model.FusedThreatAssessment
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.domain.repository.CellRepository
import com.bp22intel.edgesentinel.domain.repository.ScanRepository
import com.bp22intel.edgesentinel.fusion.DashboardPosture
import com.bp22intel.edgesentinel.fusion.OverallThreatDashboard
import com.bp22intel.edgesentinel.fusion.SensorFusionEngine
import com.bp22intel.edgesentinel.sensor.MotionDetector
import com.bp22intel.edgesentinel.sensor.MotionState
import com.bp22intel.edgesentinel.service.MonitoringService
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class DashboardViewModel @Inject constructor(
    private val alertDao: com.bp22intel.edgesentinel.data.local.dao.AlertDao,
    private val runner: ScanRunner,
    private val policy: MonitoringPolicy,
    val live: LiveStatus,
    private val sensorFusionEngine: SensorFusionEngine,
    private val overallThreatDashboard: OverallThreatDashboard,
    private val threatAnalyst: com.bp22intel.edgesentinel.analysis.ThreatAnalyst,
    private val motionDetector: MotionDetector,
    val alertExporter: AlertExporter
) : ViewModel() {


    val fusedAssessment: StateFlow<FusedThreatAssessment> = sensorFusionEngine.currentAssessment

    val dashboardPosture: StateFlow<DashboardPosture> = sensorFusionEngine.currentAssessment
        .map { assessment -> overallThreatDashboard.computePosture(assessment) }
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5000),
            overallThreatDashboard.computePosture(FusedThreatAssessment.clear())
        )

    val currentCell: StateFlow<CellTower?> = live.serving
    val message = policy.message
    val recentAlerts: StateFlow<List<Alert>> = com.bp22intel.edgesentinel.data.WipeInProgress.guard(alertDao.openAlerts(10))
        .map { list -> list.map { it.toDomain() } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val isMonitoring: StateFlow<Boolean> = MonitoringService.isRunning

    private val _monitoringStartTime = MutableStateFlow(0L)
    val monitoringStartTime: StateFlow<Long> = _monitoringStartTime.asStateFlow()

    private val _isRefreshing = MutableStateFlow(false)
    val isRefreshing: StateFlow<Boolean> = _isRefreshing.asStateFlow()

    /** Current motion state from accelerometer-based motion detector. */
    val motionState: StateFlow<MotionState> = motionDetector.motionState

    /** AI situation brief - real analysis from ThreatAnalyst engine */
    val situationBrief: StateFlow<com.bp22intel.edgesentinel.analysis.SituationBrief> =
        kotlinx.coroutines.flow.combine(
            recentAlerts,
            currentCell,
            live.status,
            motionDetector.motionState,
            com.bp22intel.edgesentinel.mesh.CooperativeLocalizationManager.globalTrilaterations
        ) { alerts, cell, status, motion, coopTrilaterations ->
            val brief = threatAnalyst.analyzeSituation(
                alerts = alerts,
                cellInfo = cell,
                isMoving = motion == MotionState.WALKING || motion == MotionState.DRIVING
            )
            if (alerts.isEmpty() || brief.allClear) return@combine brief.copy(allClear = false,
                summary = "${status.status}: ${status.coverageSummary}. ${status.activeAlertCount} open alerts.")
            // Inject cooperative localization context if available
            val locatedTrilaterations = coopTrilaterations.filter { it.hasEstimate }
            if (locatedTrilaterations.isNotEmpty()) {
                val coopText = locatedTrilaterations.joinToString(" ") { trilat ->
                    "Tower CID ${trilat.cellId} has an uncalibrated location estimate from " +
                    "${trilat.participatingDevices} Edge Sentinel devices. " +
                    "Estimated accuracy: ${trilat.accuracyLabel}."
                }
                brief.copy(cooperativeContext = coopText)
            } else brief
        }.stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5000),
            com.bp22intel.edgesentinel.analysis.SituationBrief(
                summary = "Initializing analysis...",
                overallRisk = com.bp22intel.edgesentinel.analysis.RiskLevel.LOW,
                topConcerns = emptyList(),
                recommendations = emptyList(),
                allClear = false
            )
        )

    init {
        viewModelScope.launch {
            MonitoringService.isRunning.collect { running ->
                if (running && _monitoringStartTime.value == 0L) {
                    _monitoringStartTime.value = System.currentTimeMillis()
                } else if (!running) {
                    _monitoringStartTime.value = 0L
                }
            }
        }

        viewModelScope.launch {
            recentAlerts.collect { alerts -> sensorFusionEngine.ingestDetections(alerts.map { it.asFusionEvent() }) }
        }
    }

    fun toggleMonitoring() { policy.set(!isMonitoring.value) }

    fun forceScan() {
        if (_isRefreshing.value) return
        _isRefreshing.value = true
        viewModelScope.launch {
            try { runner.run(manual = true) }
            finally { _isRefreshing.value = false }
        }
    }
}
