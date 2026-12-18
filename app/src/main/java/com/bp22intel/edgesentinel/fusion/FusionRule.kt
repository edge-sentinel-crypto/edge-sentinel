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

import com.bp22intel.edgesentinel.domain.model.FusedThreatLevel
import com.bp22intel.edgesentinel.domain.model.SensorCategory

data class TriggerCondition(
    val sensorCategory: SensorCategory,
    val detectionType: String
)

data class FusionRule(
    val id: String,
    val name: String,
    val triggerConditions: List<TriggerCondition>,
    val timeWindowMs: Long = 5 * 60 * 1000L,
    val requireSameLocation: Boolean = false,
    val resultingThreatLevel: FusedThreatLevel,
    val confidenceBoost: Double = 0.0,
    val narrativeTemplate: String
) {
    fun matches(activeDetections: List<ActiveDetection>) = evidence(activeDetections) != null

    internal fun evidence(events: List<ActiveDetection>): List<String>? {
        val choices = triggerConditions.map { condition ->
            val kind = FusionEvent.canonical(condition.detectionType)
            events.filter { event ->
                event.primary && event.sensorCategory == condition.sensorCategory &&
                    (kind == "*" || kind == FusionEvent.canonical(event.detectionType) || kind in event.facets) &&
                    (!requireSameLocation || event.hasLocation())
            }
        }.sortedBy { it.size }
        if (choices.isEmpty() || choices.first().isEmpty()) return null
        val selected = mutableListOf<ActiveDetection>()
        fun search(index: Int): Boolean {
            if (index == choices.size) return true
            for (event in choices[index]) {
                if (selected.any { it.lineageId == event.lineageId || it.eventId == event.eventId ||
                        kotlin.math.abs(it.timestamp - event.timestamp) > timeWindowMs ||
                        (requireSameLocation && !it.near(event)) }) continue
                selected.add(event)
                if (search(index + 1)) return true
                selected.removeAt(index)
            }
            return false
        }
        return if (search(0)) selected.map { it.eventId } else null
    }
}

data class ActiveDetection(
    val sensorCategory: SensorCategory,
    val detectionType: String,
    val description: String,
    val score: Double,
    val timestamp: Long,
    val latitude: Double? = null,
    val longitude: Double? = null,
    val targetKey: String? = null,
    val eventId: String = "$sensorCategory:${FusionEvent.canonical(detectionType)}:$timestamp:${targetKey ?: description}",
    val lineageId: String = eventId,
    val facets: Set<String> = emptySet(),
    val primary: Boolean = true,
    val receiverAccuracyM: Double? = null
) {
    internal fun hasLocation() = latitude != null && longitude != null &&
        latitude in -90.0..90.0 && longitude in -180.0..180.0 &&
        (receiverAccuracyM == null || receiverAccuracyM in 0.0..111.0)

    internal fun near(other: ActiveDetection): Boolean {
        val dy = Math.toRadians(other.latitude!! - latitude!!)
        val dx = Math.toRadians(other.longitude!! - longitude!!)
        val a = Math.pow(kotlin.math.sin(dy / 2), 2.0) + kotlin.math.cos(Math.toRadians(latitude)) *
            kotlin.math.cos(Math.toRadians(other.latitude)) * Math.pow(kotlin.math.sin(dx / 2), 2.0)
        return 12_742_000 * kotlin.math.asin(kotlin.math.sqrt(a.coerceIn(0.0, 1.0))) +
            (receiverAccuracyM ?: 0.0) + (other.receiverAccuracyM ?: 0.0) <= 111.0
    }
}
