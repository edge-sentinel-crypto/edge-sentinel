/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.fusion

import kotlinx.coroutines.*

import com.bp22intel.edgesentinel.domain.model.ContributingSignal
import com.bp22intel.edgesentinel.domain.model.FusedThreatAssessment
import com.bp22intel.edgesentinel.domain.model.FusedThreatLevel
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.model.SensorCategoryScore
import com.bp22intel.edgesentinel.domain.model.ThreatTrend
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SensorFusionEngine @Inject constructor(
    private val threatNarrator: ThreatNarrator
) {
    private val _currentAssessment = MutableStateFlow(FusedThreatAssessment.clear())
    private val assessment = _currentAssessment.asStateFlow()
    val currentAssessment: StateFlow<FusedThreatAssessment>
        get() { tick(); return assessment }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var timer: Job? = null
    private var nextExpiry = Long.MAX_VALUE
    private val deadlines = linkedMapOf<String, Long>()
    private val replays = linkedMapOf<String, Long>()
    private var baselineDeadline = Long.MAX_VALUE
    private val evidence = MutableStateFlow<Map<String, List<String>>>(emptyMap())
    val matchedEventIds = evidence.asStateFlow()
    internal var wallTime: () -> Long = System::currentTimeMillis
    internal var elapsed = { System.nanoTime() / 1_000_000 }
    private data class TrendPoint(val timestamp: Long, val overallLevel: FusedThreatLevel)

    private val activeDetections = mutableListOf<ActiveDetection>()
    private val assessmentHistory = mutableListOf<TrendPoint>()

    var correlationWindowMs: Long = 5 * 60 * 1000L
    private var baselineAnomalyScore: Double = 0.0
    private var peerCorroborationCount: Int = 0

    @Synchronized
    fun ingestDetection(detection: ActiveDetection) = ingestDetections(listOf(detection))

    @Synchronized
    fun ingestDetections(detections: List<ActiveDetection>) {
        val now = wallTime()
        pruneExpiredDetections()
        var changed = false
        for (d in detections) {
            val age = now - d.timestamp
            if (age !in 0 until correlationWindowMs || d.eventId in deadlines || !d.score.isFinite()) continue
            val replay = "${d.sensorCategory}:${FusionEvent.canonical(d.detectionType)}:${d.lineageId}"
            if (d.eventId.isBlank() || d.lineageId.isBlank() || replay in replays) continue
            if (activeDetections.size >= 512) activeDetections.removeAt(0)
            val deadline = elapsed() + correlationWindowMs - age
            deadlines[d.eventId] = deadline
            replays[replay] = deadline
            if (deadlines.size > 1024) deadlines.remove(deadlines.keys.first())
            if (replays.size > 1024) replays.remove(replays.keys.first())
            activeDetections.add(d.copy(detectionType = FusionEvent.canonical(d.detectionType)))
            changed = true
        }
        if (changed || elapsed() >= nextExpiry) recomputeAssessment()
    }

    @Synchronized
    fun updateBaselineAnomalyScore(score: Double) {
        baselineDeadline = elapsed() + correlationWindowMs
        baselineAnomalyScore = score.coerceIn(0.0, 1.0)
        recomputeAssessment()
    }

    @Synchronized
    fun updatePeerCorroboration(peerCount: Int) {
        peerCorroborationCount = peerCount.coerceAtLeast(0)
        recomputeAssessment()
    }

    /**
     * Dismiss the one active detection matching [eventId].
     * Called when a user marks an alert as known-device or false-positive.
     */
    @Synchronized
    fun dismissDetection(eventId: String) {
        activeDetections.removeAll { it.eventId == eventId }
        recomputeAssessment()
    }

    @Synchronized
    fun trustWifiTarget(key: String) {
        activeDetections.removeAll { it.sensorCategory == SensorCategory.WIFI && it.targetKey == key &&
            "WIFI_SECURITY_DOWNGRADE" !in it.facets }
        recomputeAssessment()
    }

    @Synchronized
    fun dismissTarget(key: String) {
        if (key.isBlank()) return
        activeDetections.removeAll { it.targetKey == key }
        recomputeAssessment()
    }

    @Synchronized
    fun recalculate() = recomputeAssessment()

    @Synchronized
    fun tick() {
        if (elapsed() >= nextExpiry || activeDetections.any { wallTime() - it.timestamp >= correlationWindowMs }) {
            recomputeAssessment()
        }
    }

    @Synchronized
    fun clearAll() {
        timer?.cancel()
        nextExpiry = Long.MAX_VALUE
        baselineDeadline = Long.MAX_VALUE
        evidence.value = emptyMap()
        deadlines.clear()
        replays.clear()
        assessmentHistory.clear()
        activeDetections.clear()
        baselineAnomalyScore = 0.0
        peerCorroborationCount = 0
        _currentAssessment.value = FusedThreatAssessment.clear()
    }

    private fun pruneExpiredDetections() {
        val time = elapsed()
        val now = wallTime()
        deadlines.entries.removeAll { it.value <= time }
        replays.entries.removeAll { it.value <= time }
        activeDetections.removeAll { it.eventId !in deadlines || now - it.timestamp >= correlationWindowMs }
        if (time >= baselineDeadline) {
            baselineDeadline = Long.MAX_VALUE
            baselineAnomalyScore = 0.0
        }
    }

    private fun recomputeAssessment() {
        val now = wallTime()
        pruneExpiredDetections()
        val next = minOf(baselineDeadline, deadlines.values.minOrNull() ?: Long.MAX_VALUE)
        if (nextExpiry != next) {
            timer?.cancel()
            nextExpiry = next
            if (next != Long.MAX_VALUE) timer = scope.launch {
                delay((next - elapsed()).coerceAtLeast(1))
                synchronized(this@SensorFusionEngine) {
                    if (nextExpiry == next) {
                        nextExpiry = Long.MAX_VALUE
                        recomputeAssessment()
                    }
                }
            }
        }
        if (activeDetections.isEmpty() && baselineAnomalyScore <= 0.3) {
            evidence.value = emptyMap()
            val assessment = FusedThreatAssessment.clear()
            recordAndEmit(assessment)
            return
        }

        // Temporal correlation: group detections within the correlation window
        val temporallyCorrelated = activeDetections.filter {
            now - it.timestamp <= correlationWindowMs
        }

        // Spatial correlation: cluster detections at same location
        val matches = FusionRuleSet.getAllRules().mapNotNull { rule ->
            rule.evidence(temporallyCorrelated)?.let { rule to it }
        }
        evidence.value = matches.associate { (rule, ids) -> rule.id to ids }
        val matchedRules = matches.map { it.first }

        var overallLevel = matchedRules
            .maxByOrNull { it.resultingThreatLevel.ordinal_rank }
            ?.resultingThreatLevel
            ?: if (temporallyCorrelated.isNotEmpty()) FusedThreatLevel.ELEVATED
            else FusedThreatLevel.CLEAR

        // Compute base confidence from matched rules and signal quality
        var confidence = computeBaseConfidence(matchedRules, temporallyCorrelated)

        // Baseline anomaly boost: if > 0.7 and any detection exists, boost confidence by 50%
        if (baselineAnomalyScore > 0.7 && temporallyCorrelated.isNotEmpty()) {
            confidence = (confidence * 1.5).coerceAtMost(1.0)
        }

        // Mesh peer corroboration boost: confidence * (peer_count * 0.3)
        if (peerCorroborationCount > 0) {
            val peerBoost = 1.0 + (peerCorroborationCount * 0.3)
            confidence = (confidence * peerBoost).coerceAtMost(1.0)
        }

        // If high baseline anomaly with no specific detections, at least ELEVATED
        if (baselineAnomalyScore > 0.7 && overallLevel == FusedThreatLevel.CLEAR) {
            overallLevel = FusedThreatLevel.ELEVATED
        }

        // Build contributing signals
        val contributingSignals = temporallyCorrelated.map { detection ->
            ContributingSignal(
                category = detection.sensorCategory,
                detectionType = detection.detectionType,
                description = detection.description,
                score = detection.score,
                timestamp = detection.timestamp
            )
        }

        // Compute per-category scores
        val categoryScores = computeCategoryScores(temporallyCorrelated)

        // Compute trend from history
        val trend = computeTrend()

        // Generate narrative
        val narrative = threatNarrator.generateNarrative(
            matchedRules = matchedRules,
            signals = contributingSignals,
            overallLevel = overallLevel,
            baselineAnomalyScore = baselineAnomalyScore,
            peerCorroborationCount = peerCorroborationCount
        )

        // Time since last significant detection
        val lastSignificant = temporallyCorrelated
            .filter { it.score > 0.5 }
            .maxByOrNull { it.timestamp }
            ?.timestamp

        val assessment = FusedThreatAssessment(
            overallLevel = overallLevel,
            contributingSignals = contributingSignals,
            confidence = confidence,
            narrative = narrative,
            timestamp = now,
            trend = trend,
            categoryScores = categoryScores,
            activeThreatCount = temporallyCorrelated.size,
            timeSinceLastSignificantDetection = lastSignificant?.let { now - it }
        )

        recordAndEmit(assessment)
    }

    private fun computeBaseConfidence(
        matchedRules: List<FusionRule>,
        detections: List<ActiveDetection>
    ): Double {
        if (matchedRules.isEmpty() && detections.isEmpty()) return 0.0

        // Start with average detection score
        val avgScore = if (detections.isNotEmpty()) {
            detections.map { it.score }.average()
        } else 0.3

        // Add confidence boosts from matched rules
        val ruleBoost = matchedRules.sumOf { it.confidenceBoost }

        // Multi-sensor correlation increases confidence
        val sensorDiversity = detections.map { it.sensorCategory }.distinct().size
        val diversityBoost = (sensorDiversity - 1).coerceAtLeast(0) * 0.1

        return (avgScore + ruleBoost + diversityBoost).coerceIn(0.0, 1.0)
    }

    private fun computeCategoryScores(
        detections: List<ActiveDetection>
    ): List<SensorCategoryScore> {
        return SensorCategory.entries.map { category ->
            val categoryDetections = detections.filter { it.sensorCategory == category }
            SensorCategoryScore(
                category = category,
                score = if (categoryDetections.isNotEmpty()) {
                    categoryDetections.maxOf { it.score }
                } else if (category == SensorCategory.BASELINE) {
                    baselineAnomalyScore
                } else 0.0,
                activeThreatCount = categoryDetections.size,
                latestDetection = categoryDetections
                    .maxByOrNull { it.timestamp }
                    ?.description
            )
        }
    }

    private fun computeTrend(): ThreatTrend {
        if (assessmentHistory.size < 2) return ThreatTrend.STABLE

        val oneHourAgo = wallTime() - 60 * 60 * 1000L
        val recentHistory = assessmentHistory.filter { it.timestamp > oneHourAgo }
        if (recentHistory.size < 2) return ThreatTrend.STABLE

        val halfPoint = recentHistory.size / 2
        val olderHalf = recentHistory.subList(0, halfPoint)
        val newerHalf = recentHistory.subList(halfPoint, recentHistory.size)

        val olderAvg = olderHalf.map { it.overallLevel.ordinal_rank }.average()
        val newerAvg = newerHalf.map { it.overallLevel.ordinal_rank }.average()

        return when {
            newerAvg > olderAvg + 0.3 -> ThreatTrend.WORSENING
            newerAvg < olderAvg - 0.3 -> ThreatTrend.IMPROVING
            else -> ThreatTrend.STABLE
        }
    }

    private fun recordAndEmit(assessment: FusedThreatAssessment) {
        assessmentHistory.add(TrendPoint(assessment.timestamp, assessment.overallLevel))
        if (assessmentHistory.size > 256) assessmentHistory.removeAt(0)
        // Keep last hour of history
        val oneHourAgo = wallTime() - 60 * 60 * 1000L
        assessmentHistory.removeAll { it.timestamp < oneHourAgo }
        _currentAssessment.value = assessment
    }
}
