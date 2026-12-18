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

import com.bp22intel.edgesentinel.sensor.usableRadio
import com.bp22intel.edgesentinel.data.WipeInProgress
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

import android.content.Context
import android.telephony.CellInfoLte
import com.bp22intel.edgesentinel.data.sensor.timingIdentity
import com.bp22intel.edgesentinel.domain.model.TowerIdentity
import android.telephony.TelephonyManager
import com.bp22intel.edgesentinel.data.local.dao.EstimatedTowerPositionDao
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.data.local.entity.EstimatedTowerPositionEntity
import com.bp22intel.edgesentinel.data.local.entity.KnownTowerEntity
import com.bp22intel.edgesentinel.domain.model.CellTower
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.sensor.MotionDetector
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.*

/**
 * Continuously estimates and refines tower positions as new signal
 * readings arrive from each scan cycle.
 *
 * Each observed tower accumulates readings from different user locations.
 * More readings from diverse positions → better trilateration → tighter
 * accuracy circle.
 *
 * A single receiver fix is never a transmitter fix. Publication requires
 * a matching public reference or a converged, non-degenerate solution.
 *
 * All processing is LOCAL. No data leaves the device.
 */
@Singleton
class TowerPositionTracker @Inject constructor(
    @ApplicationContext private val context: Context,
    private val estimatedPositionDao: EstimatedTowerPositionDao,
    private val knownTowerDao: KnownTowerDao,
    private val motionDetector: MotionDetector
) {
    companion object {
        private const val MIN_MOVEMENT_M = 30.0
        internal const val MAX_TOWERS = 256
        private const val MAX_READINGS_PER_TOWER = 100
        private const val PERSIST_BATCH_SIZE = 20
        private const val READING_MAX_AGE_MS = 60 * 60 * 1000L // 1 hour (longer than ThreatGeolocation)
        private const val DB_PRUNE_AGE_MS = 30L * 24 * 60 * 60 * 1000L // 30 days
        private const val TA_STEP_METERS = 78.12
    }

    private val writer = Mutex()
    private val towerReadings = LinkedHashMap<String, MutableList<TowerReading>>(128, 0.75f, true)
    private val knownTowerCache = LinkedHashMap<String, Pair<Long, KnownTowerEntity?>>(128, 0.75f, true)
    private val positions = LinkedHashMap<String, EstimatedTowerPositionEntity>(128, 0.75f, true)
    private val _estimatedPositions = MutableStateFlow<Map<String, EstimatedTowerPositionEntity>>(emptyMap())
    val estimatedPositions = _estimatedPositions.asStateFlow()
    private val dirtyTowers = linkedMapOf<String, EstimatedTowerPositionEntity>()
    private var lastPersistTime = 0L
    private val heat = MutableStateFlow<Map<Long, List<HeatMapPoint>>>(emptyMap())
    val heatMapPoints = heat.asStateFlow()

    @Synchronized internal fun recordHeat(point: HeatMapPoint) {
        if (point.rssi !in -160..-1 || point.lat !in -90.0..90.0 || point.lng !in -180.0..180.0) return
        val now = System.currentTimeMillis()
        if (now - point.timestamp !in 0..1_800_000L) return
        val updated = heat.value.toMutableMap()
        val prior = updated.remove(point.cellId).orEmpty().filter { now - it.timestamp <= 1_800_000 }
        updated[point.cellId] = (prior + point).distinct().takeLast(100)
        if (updated.size > MAX_TOWERS) updated.remove(updated.keys.first())
        heat.value = updated
    }

    suspend fun processScanResults(
        cells: List<CellTower>,
        userLat: Double,
        userLng: Double,
        receiverAccuracyM: Double = 100.0,
        fixAtMs: Long = System.currentTimeMillis()
    ) = WipeInProgress.access {
        withContext(Dispatchers.IO) {
            writer.withLock {
                if (userLat !in -90.0..90.0 || userLng !in -180.0..180.0 || receiverAccuracyM !in 0.0..100.0) return@withLock
                val now = System.currentTimeMillis()
                val taData = collectTimingAdvanceData()
                towerReadings.values.forEach { rows -> rows.removeAll { now - it.timestamp > READING_MAX_AGE_MS } }
                towerReadings.entries.removeAll { it.value.isEmpty() }
                for (cell in cells.distinctBy { it.identity }) {
                    if (!cell.usableRadio() || now - cell.lastSeen !in 0..60_000 || abs(cell.lastSeen - fixAtMs) > 30_000) continue
                    val towerId = cell.identity.key
                    if (dirtyTowers.size >= MAX_TOWERS && towerId !in dirtyTowers) persist()
                    val rows = towerReadings.getOrPut(towerId) { mutableListOf() }
                    if (towerReadings.size > MAX_TOWERS) towerReadings.remove(towerReadings.keys.first())
                    if (rows.lastOrNull()?.let { it.timestamp >= cell.lastSeen } == true) continue
                    val ta = taData.find { it.identity == cell.identity && abs(it.timestamp - cell.lastSeen) <= 5000 }
                    val range = ta?.distanceM ?: PropagationModels.okumuraHataDistance(cell.signalStrength)
                    rows.add(TowerReading(userLat, userLng, cell.signalStrength, cell.lastSeen, range,
                        ta?.timingAdvance, ta?.distanceM, receiverAccuracyM))
                    if (rows.size > MAX_READINGS_PER_TOWER) rows.removeAt(0)
                    recordHeat(HeatMapPoint(userLat, userLng, cell.signalStrength, cell.cid, cell.lastSeen))
                    reEstimateTowerPosition(towerId, cell.mcc, cell.mnc, cell.lacTac, cell.cid, cell.radio)
                }
                _estimatedPositions.value = positions.toMap()
                if (now - lastPersistTime >= 5000 || dirtyTowers.size >= PERSIST_BATCH_SIZE) persist()
            }
        }
    }

    // Historical bilateration, centroid and hash-bearing estimates are not valid target fixes.
    private fun supported(p: EstimatedTowerPositionEntity) = p.estimatedLat in -90.0..90.0 &&
        p.estimatedLon in -180.0..180.0 && p.accuracyMeters.isFinite() && p.accuracyMeters > 0 &&
        (p.techniques == "KNOWN_TOWER_DB" || p.techniques.contains("GEOMETRY_V2"))

    fun observeTowerPosition(towerId: String): Flow<EstimatedTowerPositionEntity?> {
        return WipeInProgress.guard(estimatedPositionDao.observeByTowerId(towerId)).map { it?.takeIf(::supported) }
    }

    /**
     * Get a Flow for a specific tower by cell identity.
     */
    fun observeTowerPosition(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): Flow<EstimatedTowerPositionEntity?> {
        return WipeInProgress.guard(estimatedPositionDao.observeByCell(mcc, mnc, lac, cid, radio)).map { it?.takeIf(::supported) }
    }

    /**
     * Observe all estimated tower positions. Used by ThreatMapViewModel.
     */
    fun observeAllPositions(): Flow<List<EstimatedTowerPositionEntity>> {
        return WipeInProgress.guard(estimatedPositionDao.observeAll()).map { it.filter(::supported) }
    }

    /**
     * Look up a tower's estimated position (one-shot).
     */
    suspend fun getEstimatedPosition(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): EstimatedTowerPositionEntity? {
        return WipeInProgress.access {
            _estimatedPositions.value[TowerIdentity(radio, mcc, mnc, lac, cid).key]
                ?: estimatedPositionDao.findByCell(mcc, mnc, lac, cid, radio)?.takeIf(::supported)
        }
    }

    /**
     * Prune stale data - call periodically (e.g., daily from a worker).
     */
    // WipeCacheRegistry invokes reset after the admission gate has drained all writers.
    @Synchronized fun reset() {
        towerReadings.clear()
        dirtyTowers.clear()
        lastPersistTime = 0L
        positions.clear()
        knownTowerCache.clear()
        _estimatedPositions.value = emptyMap()
        heat.value = emptyMap()
    }

    suspend fun pruneStaleData() = WipeInProgress.access {
        writer.withLock {
            val cutoff = System.currentTimeMillis() - DB_PRUNE_AGE_MS
            estimatedPositionDao.deleteOlderThan(cutoff)
            positions.entries.removeAll { it.value.lastUpdated < cutoff }
            _estimatedPositions.value = positions.toMap()
        }
    }

    private data class TowerReading(
        val userLat: Double,
        val userLng: Double,
        val rssi: Int,
        val timestamp: Long,
        val estimatedDistanceM: Double,
        val timingAdvance: Int? = null,
        val taDistanceM: Double? = null,
        val receiverAccuracyM: Double
    )

    private data class TimingAdvanceInfo(
        val identity: TowerIdentity,
        val timingAdvance: Int,
        val distanceM: Double,
        val timestamp: Long
    )

    private suspend fun reEstimateTowerPosition(
        towerId: String,
        mcc: Int,
        mnc: Int,
        lac: Int,
        cid: Long,
        radio: String
    ) {
        val readings = synchronized(towerReadings) {
            towerReadings[towerId]?.toList() ?: return
        }
        if (readings.isEmpty()) return

        val techniques = mutableSetOf<String>()
        val knownTower = lookupKnownTower(mcc, mnc, lac, cid, radio)
        val estimate = if (knownTower != null) {
            techniques.add("KNOWN_TOWER_DB")
            NlsResult(knownTower.latitude, knownTower.longitude, knownTower.range.coerceAtLeast(200).toDouble())
        } else {
            val distinct = pickSpatiallyDistinct(readings)
            val solve = runNlsTrilateration(distinct) ?: return
            techniques.add("TRILATERATION_NLS")
            techniques.add("GEOMETRY_V2")
            if (distinct.any { it.taDistanceM != null }) techniques.add("TIMING_ADVANCE")
            solve
        }
        val (estLat, estLng, accuracyM) = estimate
        val confidenceScore = computeConfidence(readings.size, techniques, accuracyM)

        val entity = EstimatedTowerPositionEntity(
            towerId = towerId,
            mcc = mcc,
            mnc = mnc,
            lac = lac,
            cid = cid,
            radio = radio,
            estimatedLat = estLat,
            estimatedLon = estLng,
            accuracyMeters = accuracyM,
            readingCount = readings.size,
            lastUpdated = readings.last().timestamp,
            techniques = techniques.joinToString(","),
            confidenceScore = confidenceScore
        )

        // Update in-memory state (triggers Flow emissions)
        if (!supported(entity)) return
        positions[towerId] = entity
        if (positions.size > MAX_TOWERS) positions.remove(positions.keys.first())
        dirtyTowers[towerId] = entity
    }

    private fun runNlsTrilateration(readings: List<TowerReading>): NlsResult? {
        if (readings.size < 3) return null

        val positions = readings.map { doubleArrayOf(it.userLat, it.userLng) }.toTypedArray()
        val distances = readings.map { it.taDistanceM ?: it.estimatedDistanceM }.toDoubleArray()

        val result = NonlinearLeastSquares.solve(positions, distances) ?: return null

        // Dynamic accuracy
        val taCount = readings.count { it.taDistanceM != null }
        val rssiCount = readings.size - taCount
        val taContrib = if (taCount > 0) taCount.toDouble() / (39.0 * 39.0) else 0.0
        val rssiContrib = if (rssiCount > 0) rssiCount.toDouble() / (35.0 * 35.0) else 0.0
        val gdop = when {
            readings.size <= 3 -> 2.5
            readings.size <= 6 -> 1.8
            readings.size <= 10 -> 1.3
            readings.size <= 20 -> 1.1
            else -> 1.0
        }
        val accuracy = (gdop / sqrt(taContrib + rssiContrib)).coerceIn(3.0, 500.0)

        return NlsResult(result.latitude, result.longitude, maxOf(accuracy, result.residualM, readings.maxOf { it.receiverAccuracyM }, if (rssiCount > 0) 150.0 else 40.0))
    }

    private data class NlsResult(val lat: Double, val lng: Double, val accuracy: Double)

    /** Heuristic confidence, not a calibrated probability. */
    private fun computeConfidence(readingCount: Int, techniques: Set<String>, accuracyM: Double): Float {
        var score = 0.0f

        // Reading count contribution (0.0 → 0.5)
        score += when {
            readingCount >= 30 -> 0.5f
            readingCount >= 15 -> 0.4f
            readingCount >= 8 -> 0.3f
            readingCount >= 3 -> 0.2f
            else -> 0.1f
        }

        // Technique quality contribution (0.0 → 0.3)
        if ("KNOWN_TOWER_DB" in techniques) score += 0.3f
        else if ("TRILATERATION_NLS" in techniques) score += 0.25f
        else if ("TIMING_ADVANCE" in techniques) score += 0.2f
        else score += 0.05f

        // Accuracy contribution (0.0 → 0.2)
        score += when {
            accuracyM <= 50 -> 0.2f
            accuracyM <= 100 -> 0.15f
            accuracyM <= 200 -> 0.1f
            accuracyM <= 400 -> 0.05f
            else -> 0.0f
        }

        return score.coerceIn(0.0f, 1.0f)
    }

    private fun pickSpatiallyDistinct(readings: List<TowerReading>): List<TowerReading> {
        if (readings.isEmpty()) return emptyList()
        val result = mutableListOf(readings.first())
        for (r in readings) {
            if (result.all { haversineM(it.userLat, it.userLng, r.userLat, r.userLng) >= MIN_MOVEMENT_M }) {
                result.add(r)
            }
        }
        return result
    }

    // The mutex serializes writers and flushes. Never acknowledge before a successful commit.
    private suspend fun persist() {
        if (dirtyTowers.isEmpty()) return
        estimatedPositionDao.upsertAll(dirtyTowers.values.toList())
        dirtyTowers.clear()
        lastPersistTime = System.currentTimeMillis()
    }

    suspend fun flushToDisk() = WipeInProgress.access { writer.withLock { persist() } }

    @Suppress("MissingPermission")
    private fun collectTimingAdvanceData(): List<TimingAdvanceInfo> {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return emptyList()
        return try {
            tm.allCellInfo?.filterIsInstance<CellInfoLte>()?.mapNotNull { cellInfo ->
                val identity = cellInfo.cellIdentity
                val signal = cellInfo.cellSignalStrength
                val ta = signal.timingAdvance
                if (ta <= 0 || ta == Int.MAX_VALUE) return@mapNotNull null
                TimingAdvanceInfo(
                    identity = identity.timingIdentity() ?: return@mapNotNull null,
                    timingAdvance = ta,
                    distanceM = ta * TA_STEP_METERS,
                    timestamp = System.currentTimeMillis() -
                        (android.os.SystemClock.elapsedRealtimeNanos() - cellInfo.timeStamp) / 1_000_000
                )
            } ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private suspend fun lookupKnownTower(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): KnownTowerEntity? {
        val key = "$radio:$mcc:$mnc:$lac:$cid"
        val now = System.currentTimeMillis()
        val cached = knownTowerCache[key]
        if (cached != null && now - cached.first in 0..300_000) return cached.second
        val entity = knownTowerDao.findTower(mcc, mnc, lac, cid, radio)
        knownTowerCache[key] = now to entity
        if (knownTowerCache.size > MAX_TOWERS) knownTowerCache.remove(knownTowerCache.keys.first())
        return entity
    }

    // ── Geo math (local copies to avoid depending on ThreatGeolocation) ──

    private fun haversineM(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val R = 6_371_000.0
        val dLat = Math.toRadians(lat2 - lat1)
        val dLng = Math.toRadians(lng2 - lng1)
        val a = sin(dLat / 2).pow(2) +
            cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) *
            sin(dLng / 2).pow(2)
        return 2.0 * R * asin(sqrt(a))
    }
}
