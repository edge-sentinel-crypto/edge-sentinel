/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.calibration

import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.data.sensor.CellInfoCollector
import com.bp22intel.edgesentinel.detection.wifi.WifiMonitor
import com.bp22intel.edgesentinel.detection.bluetooth.BleTrackingDetector
import com.bp22intel.edgesentinel.domain.model.TowerIdentity
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

import android.annotation.SuppressLint
import android.content.Context
import android.location.LocationManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlin.math.*
import javax.inject.Inject

class CalibrationService @Inject constructor(
    @ApplicationContext private val context: Context,
    private val collector: CellInfoCollector,
    private val wifi: WifiMonitor,
    private val ble: BleTrackingDetector,
    private val known: KnownTowerDao
) {
    data class CalibrationSample(
        val timestamp: Long,
        val gpsLat: Double,
        val gpsLng: Double,
        val gpsAccuracy: Float,
        val cellTowers: List<CellSample>,
        val wifiAps: List<WifiSample>,
        val bleDevices: List<BleSample>
    )

    data class CellSample(
        val mcc: Int, val mnc: Int, val lac: Int, val cid: Long,
        val rssi: Int, val radio: String, val capturedAt: Long
    )

    data class WifiSample(
        val bssid: String, val ssid: String, val rssi: Int, val frequencyMhz: Int
    )

    data class BleSample(
        val address: String, val rssi: Int, val name: String?
    )

    data class CalibrationResults(
        val totalSamples: Int,
        val durationMinutes: Double,
        val distanceTraveledMeters: Double,
        val cellAccuracy: AccuracyMetrics?,
        val wifiAccuracy: AccuracyMetrics?,
        val bleAccuracy: AccuracyMetrics?,
        val recommendedCellExponent: Double?,
        val recommendedWifiExponent: Double?,
        val recommendedBleExponent: Double?,
        val timestamp: Long = System.currentTimeMillis(),
        val fittedCellIntercept: Double? = null
    )

    data class AccuracyMetrics(
        val meanErrorMeters: Double,
        val medianErrorMeters: Double,
        val p90ErrorMeters: Double,
        val sampleCount: Int
    )

    private val _isCalibrating = MutableStateFlow(false)
    val isCalibrating: StateFlow<Boolean> = _isCalibrating.asStateFlow()

    private val _samples = MutableStateFlow<List<CalibrationSample>>(emptyList())
    val samples: StateFlow<List<CalibrationSample>> = _samples.asStateFlow()

    private val _sampleCount = MutableStateFlow(0)
    val sampleCount: StateFlow<Int> = _sampleCount.asStateFlow()

    private var calibrationJob: Job? = null
    private val locationManager by lazy {
        context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
    }

    enum class Status { IDLE, COLLECTING, INSUFFICIENT_DATA, FITTED }
    private val _status = MutableStateFlow(Status.IDLE)
    val status = _status.asStateFlow()
    private val sessions = Mutex()
    @Volatile private var fit: CalibrationResults? = null

    suspend fun startCalibration(owner: CoroutineScope) = sessions.withLock {
        if (_isCalibrating.value) return@withLock
        calibrationJob?.cancelAndJoin()
        _samples.value = emptyList()
        _sampleCount.value = 0
        _isCalibrating.value = true
        _status.value = Status.COLLECTING
        fit = null
        calibrationJob = owner.launch(Dispatchers.IO) {
            try {
                withTimeoutOrNull(30 * 60_000L) {
                    while (isActive) {
                        WipeInProgress.access { collectSample() }
                        delay(5000)
                    }
                }
            } catch (_: com.bp22intel.edgesentinel.data.WipeInProgressException) {
                _samples.value = emptyList()
                _sampleCount.value = 0
                fit = null
            } finally {
                _isCalibrating.value = false
                _status.value = Status.INSUFFICIENT_DATA
            }
        }
    }

    suspend fun stopCalibration(): CalibrationResults? = sessions.withLock {
        calibrationJob?.cancelAndJoin()
        calibrationJob = null
        _isCalibrating.value = false
        val result = try {
            withContext(Dispatchers.IO) { WipeInProgress.access { analyzeCalibrationData(_samples.value) } }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
        _samples.value = emptyList()
        _status.value = if (result == null) Status.INSUFFICIENT_DATA else Status.FITTED
        fit = result
        result
    }

    @SuppressLint("MissingPermission")
    private fun collectSample() {
        val fix = try {
            locationManager.getLastKnownLocation(LocationManager.GPS_PROVIDER)
        } catch (_: SecurityException) { null } catch (_: IllegalArgumentException) { null } ?: return
        val age = android.os.SystemClock.elapsedRealtimeNanos() - fix.elapsedRealtimeNanos
        if (fix.latitude !in -90.0..90.0 || fix.longitude !in -180.0..180.0 || !fix.hasAccuracy() || fix.accuracy !in 0f..20f || age !in 0..10_000_000_000L ||
            fix.time <= (_samples.value.lastOrNull()?.timestamp ?: 0)) return
        val cells = collector.getCurrentCellInfo().filter { abs(it.lastSeen - fix.time) <= 5000 }
            .distinctBy { it.identity }.take(64).map {
                CellSample(it.mcc, it.mnc, it.lacTac, it.cid, it.signalStrength, it.radio, it.lastSeen)
            }
        val aps = wifi.latestScan.value.accessPoints.filter { abs(it.timestamp - fix.time) <= 5000 }
            .take(64).map { WifiSample(it.bssid, it.ssid, it.signalStrength, it.frequency) }
        val devices = ble.lastScanResults.value.filter {
            abs(it.timestampNanos - fix.elapsedRealtimeNanos) <= 5_000_000_000L && it.rssi in -127..-1
        }.take(64).mapNotNull { result ->
            runCatching { BleSample(result.device.address, result.rssi, result.scanRecord?.deviceName) }.getOrNull()
        }
        if (cells.isEmpty() && aps.isEmpty() && devices.isEmpty()) return
        val sample = CalibrationSample(fix.time, fix.latitude, fix.longitude, fix.accuracy, cells, aps, devices)
        _samples.value = (_samples.value + sample).takeLast(240)
        _sampleCount.value = _samples.value.size
    }

    private suspend fun analyzeCalibrationData(samples: List<CalibrationSample>): CalibrationResults? {
        if (samples.size < 8) return null
        // Never pool different transmitters: path-loss intercept depends on transmitter power.
        val groups = samples.flatMap { sample -> sample.cellTowers.map { sample to it } }
            .groupBy { (_, cell) -> TowerIdentity(cell.radio, cell.mcc, cell.mnc, cell.lac, cell.cid) }
        for ((id, group) in groups.entries.sortedByDescending { it.value.size }.take(32)) {
            val readings = group.distinctBy { it.second.capturedAt }
            if (readings.size < 8) continue
            val reference = known.findTower(id.mcc, id.mnc, id.area, id.cid, id.radio) ?: continue
            val rows = readings.map { (fix, cell) ->
                haversineDistance(fix.gpsLat, fix.gpsLng, reference.latitude, reference.longitude) to cell.rssi
            }.filter { it.first >= maxOf(50.0, reference.range.toDouble()) }
            val model = fitPathLoss(rows) ?: continue
            val errors = rows.filterIndexed { i, _ -> i % 4 == 3 }.map { (distance, rssi) ->
                abs(10.0.pow((model.intercept - rssi) / (10 * model.exponent)) - distance)
            }.sorted()
            val accuracy = AccuracyMetrics(errors.average(), errors[errors.size / 2],
                errors[ceil(errors.size * 0.90).toInt() - 1], errors.size)
            val travel = samples.zipWithNext().sumOf { (a, b) -> haversineDistance(a.gpsLat, a.gpsLng, b.gpsLat, b.gpsLng) }
            return CalibrationResults(rows.size, (samples.last().timestamp - samples.first().timestamp) / 60_000.0,
                travel, accuracy, null, null, model.exponent, null, null, fittedCellIntercept = model.intercept)
        }
        return null
    }

    private fun haversineDistance(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val R = 6371000.0
        val dLat = Math.toRadians(lat2 - lat1)
        val dLng = Math.toRadians(lng2 - lng1)
        val a = sin(dLat / 2) * sin(dLat / 2) +
                cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) *
                sin(dLng / 2) * sin(dLng / 2)
        val clipped = a.coerceIn(0.0, 1.0)
        val c = 2 * atan2(sqrt(clipped), sqrt(1 - clipped))
        return R * c
    }

    /**
     * Export calibration data as JSON for analysis
     */
    suspend fun exportCalibrationData(): String = withContext(Dispatchers.IO) {
        WipeInProgress.access {
            val result = checkNotNull(fit) { "INSUFFICIENT_DATA" }
            val output = java.io.File(context.cacheDir, "calibration-summary.json")
            val json = org.json.JSONObject().put("samples", result.totalSamples)
                .put("cellExponent", result.recommendedCellExponent).put("p90Meters", result.cellAccuracy?.p90ErrorMeters)
                .put("cellIntercept", result.fittedCellIntercept).put("heldOutSamples", result.cellAccuracy?.sampleCount)
            output.writeText(json.toString())
            check(output.length() > 0)
            output.absolutePath
        }
    }

    suspend fun saveFit(): Boolean = withContext(Dispatchers.IO) {
        val result = fit ?: return@withContext false
        val value = result.recommendedCellExponent ?: return@withContext false
        val intercept = result.fittedCellIntercept ?: return@withContext false
        try {
            WipeInProgress.access {
                context.getSharedPreferences("calibration", Context.MODE_PRIVATE).edit()
                    .putFloat("cellExponent", value.toFloat()).putFloat("cellIntercept", intercept.toFloat())
                    .putLong("fittedAt", result.timestamp).commit()
            }
        } catch (_: com.bp22intel.edgesentinel.data.WipeInProgressException) {
            false
        }
    }
}

internal data class PathLossFit(val intercept: Double, val exponent: Double)

/** RSSI = intercept - 10 n log10(distance). Every fourth row is reserved for validation. */
internal fun fitPathLoss(rows: List<Pair<Double, Int>>): PathLossFit? {
    if (rows.size < 8 || rows.any { !it.first.isFinite() || it.first <= 0 || it.second !in -160..-1 }) return null
    val training = rows.filterIndexed { i, _ -> i % 4 != 3 }
    val xs = training.map { log10(it.first) }
    if (xs.max() - xs.min() < 0.3 || xs.distinct().size < 4) return null
    val xMean = xs.average()
    val yMean = training.map { it.second }.average()
    val slope = xs.indices.sumOf { (xs[it] - xMean) * (training[it].second - yMean) } /
        xs.sumOf { (it - xMean).pow(2) }
    val exponent = -slope / 10
    if (exponent !in 1.0..6.0) return null
    return PathLossFit(yMean - slope * xMean, exponent)
}
