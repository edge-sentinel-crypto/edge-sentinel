/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.geo

import com.bp22intel.edgesentinel.domain.model.TowerIdentity
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import org.json.JSONObject
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.*

// ─────────────────────────────────────────────────────────────────────────────
// Propagation Models
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Advanced propagation models for cellular, WiFi, and BLE distance estimation.
 */
object PropagationModels {

    /** Okumura-Hata model for urban macro-cell (150-1500 MHz). Returns meters. */
    fun okumuraHataDistance(
        rssiDbm: Int,
        frequencyMhz: Double = 900.0,
        baseHeightM: Double = 30.0,
        mobileHeightM: Double = 1.5,
        environment: Environment = Environment.URBAN
    ): Double {
        val txPower = 43.0
        val pathLoss = txPower - rssiDbm

        val aHm = when (environment) {
            Environment.URBAN_LARGE ->
                3.2 * (log10(11.75 * mobileHeightM)).pow(2) - 4.97
            else ->
                (1.1 * log10(frequencyMhz) - 0.7) * mobileHeightM -
                    (1.56 * log10(frequencyMhz) - 0.8)
        }

        val A = 69.55 + 26.16 * log10(frequencyMhz) -
            13.82 * log10(baseHeightM) - aHm
        val B = 44.9 - 6.55 * log10(baseHeightM)

        val correctedPL = when (environment) {
            Environment.SUBURBAN ->
                pathLoss + 2 * (log10(frequencyMhz / 28)).pow(2) + 5.4
            Environment.RURAL ->
                pathLoss + 4.78 * (log10(frequencyMhz)).pow(2) -
                    18.33 * log10(frequencyMhz) + 40.94
            else -> pathLoss.toDouble()
        }

        val logD = (correctedPL - A) / B
        return (10.0.pow(logD) * 1000.0).coerceIn(10.0, 50_000.0)
    }

    /** COST 231-Hata for higher frequencies (1500-2000 MHz, LTE bands). */
    fun cost231Distance(
        rssiDbm: Int,
        frequencyMhz: Double = 1800.0,
        baseHeightM: Double = 30.0,
        mobileHeightM: Double = 1.5,
        isUrban: Boolean = true
    ): Double {
        val txPower = 43.0
        val pathLoss = txPower - rssiDbm

        val aHm = (1.1 * log10(frequencyMhz) - 0.7) * mobileHeightM -
            (1.56 * log10(frequencyMhz) - 0.8)
        val cM = if (isUrban) 3.0 else 0.0

        val A = 46.3 + 33.9 * log10(frequencyMhz) -
            13.82 * log10(baseHeightM) - aHm + cM
        val B = 44.9 - 6.55 * log10(baseHeightM)

        val logD = (pathLoss - A) / B
        return (10.0.pow(logD) * 1000.0).coerceIn(10.0, 50_000.0)
    }

    /** Log-distance model for WiFi (2.4/5 GHz). */
    fun logDistanceWifi(
        rssiDbm: Int,
        referenceRssi: Int = -40,
        referenceDistanceM: Double = 1.0,
        pathLossExponent: Double = 3.0
    ): Double {
        val d = referenceDistanceM *
            10.0.pow((referenceRssi - rssiDbm) / (10.0 * pathLossExponent))
        return d.coerceIn(0.5, 500.0)
    }

    /** BLE log-distance model with calibrated TX power. */
    fun logDistanceBle(
        rssiDbm: Int,
        txPowerAtOneMeter: Int = -59,
        pathLossExponent: Double = 2.0
    ): Double {
        val d = 10.0.pow((txPowerAtOneMeter - rssiDbm) / (10.0 * pathLossExponent))
        return d.coerceIn(0.1, 100.0)
    }

    enum class Environment { URBAN, URBAN_LARGE, SUBURBAN, RURAL }
}

// ─────────────────────────────────────────────────────────────────────────────
// Geo Math Utilities
// ─────────────────────────────────────────────────────────────────────────────

private object GeoMath {
    private const val EARTH_RADIUS_M = 6_371_000.0

    /** Haversine distance in meters. */
    fun haversineM(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val dLat = Math.toRadians(lat2 - lat1)
        val dLng = Math.toRadians(lng2 - lng1)
        val a = sin(dLat / 2).pow(2) +
            cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) *
            sin(dLng / 2).pow(2)
        return 2.0 * EARTH_RADIUS_M * asin(sqrt(a))
    }

    /** Initial bearing from point 1 to point 2, in degrees [0, 360). */
    fun bearing(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val φ1 = Math.toRadians(lat1)
        val φ2 = Math.toRadians(lat2)
        val Δλ = Math.toRadians(lng2 - lng1)
        val y = sin(Δλ) * cos(φ2)
        val x = cos(φ1) * sin(φ2) - sin(φ1) * cos(φ2) * cos(Δλ)
        return (Math.toDegrees(atan2(y, x)) + 360.0) % 360.0
    }

    /** Destination point given start, bearing (degrees), and distance (meters). */
    fun destination(lat: Double, lng: Double, bearingDeg: Double, distanceM: Double): Pair<Double, Double> {
        val φ1 = Math.toRadians(lat)
        val λ1 = Math.toRadians(lng)
        val θ = Math.toRadians(bearingDeg)
        val δ = distanceM / EARTH_RADIUS_M

        val φ2 = asin(sin(φ1) * cos(δ) + cos(φ1) * sin(δ) * cos(θ))
        val λ2 = λ1 + atan2(sin(θ) * sin(δ) * cos(φ1), cos(δ) - sin(φ1) * sin(φ2))
        return Pair(Math.toDegrees(φ2), Math.toDegrees(λ2))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Data Classes
// ─────────────────────────────────────────────────────────────────────────────

/** A single geo-reading of a threat from a known user position. */
data class GeoReading(
    val userLat: Double,
    val userLng: Double,
    val rssi: Int,
    val timestamp: Long,
    val estimatedDistanceM: Double,
    /** LTE Timing Advance value, if available for this reading. */
    val timingAdvance: Int? = null
)

/** Geolocation technique used, for provenance/debugging. */
enum class GeoTechnique {
    KNOWN_TOWER_DB,
    MULTILATERATION,
    TRILATERATION_NLS,       // NEW: nonlinear least-squares trilateration
    TIMING_ADVANCE,          // NEW: LTE timing advance
    PARTICLE_FILTER,         // NEW: particle filter position estimate
    TIME_SERIES_TRIANGULATION,
    SIGNAL_GRADIENT_BEARING,
    RSSI_PROPAGATION,
    BLE_TRAJECTORY,
    WIFI_RTT,                // NEW: WiFi RTT self-positioning
    COOPERATIVE_MESH,        // NEW: cooperative multi-device
    CONFIDENCE_FUSION
}

/** Output data class - same public interface as before. */
data class GeolocatedThreat(
    val id: String,
    val latitude: Double,
    val longitude: Double,
    val accuracyMeters: Double,
    val threatLevel: ThreatLevel,
    val category: SensorCategory,
    val label: String,
    val timestamp: Long,
    val signalStrengthDbm: Int? = null,
    val bearing: Float? = null,
    /** Whether this threat was cooperatively located by multiple devices. */
    val isCooperativelyLocated: Boolean = false,
    /** Number of devices that contributed to cooperative localization. */
    val cooperativeDeviceCount: Int = 0,
    /** Total number of observations that contributed to this geolocation. */
    val observationCount: Int = 0,
    /** Number of distinct devices (including self) that contributed observations. */
    val contributingDevices: Int = 1
)

/**
 * Observation from a mesh peer about a suspicious cell.
 * Used for cooperative multi-device geolocation.
 */
data class MeshPeerObservation(
    val peerLat: Double,
    val peerLng: Double,
    val cellCid: Long,
    val rsrpDbm: Int,
    val timestamp: Long,
    val identity: TowerIdentity? = null,
    val peerId: String? = null
)

// ─────────────────────────────────────────────────────────────────────────────

/** A range is centered at a capture fix, not at the current map location. */
sealed interface TargetLocation {
    data class Point(val threat: GeolocatedThreat) : TargetLocation
    data class RangeOnly(val receiverLat: Double, val receiverLon: Double, val radiusMeters: Double,
        val receiverAccuracyMeters: Double?, val timestamp: Long) : TargetLocation
    data object Unavailable : TargetLocation
}

fun Alert.targetIdentity(): TowerIdentity? {
    val details = runCatching { JSONObject(detailsJson) }.getOrNull() ?: return null
    if (details.optBoolean("targetUnresolved") || (details.has("cid") && details.has("cellId") &&
            details.optLong("cid") != details.optLong("cellId"))) return null
    return TowerIdentity.from(details)?.takeIf { it.cid > 0 && (targetKey == null || targetKey == it.key) }
}

/** Rendering never polls the phone or trains the receiver or target models. */
@Singleton
class ThreatGeolocation @Inject constructor(
    private val knownTowerDao: KnownTowerDao,
    private val tracker: TowerPositionTracker
) {
    private val peers = ArrayDeque<MeshPeerObservation>()
    val heatMapPoints get() = tracker.heatMapPoints

    @Synchronized fun reset() { peers.clear() }
    fun addPeerHeatMapPoint(point: HeatMapPoint) = tracker.recordHeat(point)

    @Synchronized fun addMeshPeerObservation(observation: MeshPeerObservation) {
        // A bare CID cannot establish cross-operator continuity.
        if (observation.identity?.cid != observation.cellCid || observation in peers ||
            observation.rsrpDbm !in -160..-1 || System.currentTimeMillis() - observation.timestamp !in 0..120_000) return
        if (observation.peerId != null) peers.removeAll { it.peerId == observation.peerId && it.identity == observation.identity }
        peers.addLast(observation)
        if (peers.size > 100) peers.removeFirst()
    }

    @Synchronized private fun peerFix(target: TowerIdentity): Pair<NonlinearLeastSquares.TrilaterationResult, Int>? {
        val now = System.currentTimeMillis()
        val anchors = peers.filter { it.identity == target && now - it.timestamp in 0..120_000 }
            .distinctBy { it.peerLat to it.peerLng }
        if (anchors.size < 3) return null
        val result = NonlinearLeastSquares.solve(anchors.map { doubleArrayOf(it.peerLat, it.peerLng) }.toTypedArray(),
            anchors.map { PropagationModels.okumuraHataDistance(it.rsrpDbm) }.toDoubleArray()) ?: return null
        return result to anchors.size
    }

    @Suppress("UNUSED_PARAMETER")
    suspend fun geolocateThreats(alerts: List<Alert>, userLat: Double, userLng: Double): List<GeolocatedThreat> =
        alerts.mapNotNull { alert -> (locate(alert) as? TargetLocation.Point)?.threat }

    suspend fun locate(alert: Alert): TargetLocation {
        val identity = alert.targetIdentity() ?: return TargetLocation.Unavailable
        val details = JSONObject(alert.detailsJson)
        val signal = details.optInt("signalStrength", details.optInt("rssi")).takeIf { it in -160..-1 }
        fun point(lat: Double, lon: Double, accuracy: Double, count: Int, cooperative: Boolean = false): TargetLocation {
            if (lat !in -90.0..90.0 || lon !in -180.0..180.0 || !accuracy.isFinite()) return TargetLocation.Unavailable
            return TargetLocation.Point(GeolocatedThreat(alert.id.toString(), lat, lon, accuracy,
                alert.severity, SensorCategory.CELLULAR, alert.summary, alert.timestamp, signal,
                observationCount = count, isCooperativelyLocated = cooperative,
                cooperativeDeviceCount = if (cooperative) count else 0))
        }
        val (radio, mcc, mnc, area, cid) = identity
        val known = knownTowerDao.findTower(mcc, mnc, area, cid, radio)
        if (known != null) return point(known.latitude, known.longitude, known.range.coerceAtLeast(200).toDouble(), known.samples)
        val tracked = tracker.getEstimatedPosition(mcc, mnc, area, cid, radio)
        if (tracked != null && "GEOMETRY_V2" in tracked.techniques) return point(tracked.estimatedLat,
            tracked.estimatedLon, tracked.accuracyMeters, tracked.readingCount)
        peerFix(identity)?.let { (fix, count) ->
            return point(fix.latitude, fix.longitude, maxOf(150.0, fix.residualM), count, true)
        }
        val lat = details.optDouble("receiverLatitude")
        val lon = details.optDouble("receiverLongitude")
        if (signal == null || lat !in -90.0..90.0 || lon !in -180.0..180.0) return TargetLocation.Unavailable
        return TargetLocation.RangeOnly(lat, lon, PropagationModels.okumuraHataDistance(signal),
            details.optDouble("receiverAccuracyM").takeIf { it.isFinite() && it >= 0 }, alert.timestamp)
    }
}
