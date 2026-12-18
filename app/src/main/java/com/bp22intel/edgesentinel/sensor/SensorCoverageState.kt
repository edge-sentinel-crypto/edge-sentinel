package com.bp22intel.edgesentinel.sensor

import com.bp22intel.edgesentinel.domain.model.CellTower
import com.bp22intel.edgesentinel.domain.model.NetworkType
import com.bp22intel.edgesentinel.domain.model.validCid

enum class Coverage { ACTIVE, STALE, DENIED, DISABLED, UNAVAILABLE }
enum class SensorSource { CELLULAR, NR, WIFI, BLE, NETWORK, GPS, MOTION, DIAG, TYPE_ZERO_SMS }

data class SensorCoverageState(
    val sensor: SensorSource,
    val state: Coverage,
    val reason: String? = null,
    val capturedAtMs: Long? = null,
    val receivedElapsedMs: Long? = null,
    val sourceId: String? = null
) {
    fun at(elapsedMs: Long, maxAgeMs: Long): SensorCoverageState {
        if (state != Coverage.ACTIVE) return this
        val stamp = receivedElapsedMs
        return if (stamp == null || elapsedMs - stamp !in 0..maxAgeMs) copy(state = Coverage.STALE) else this
    }
}

/** Receiver evidence only. Never use this as the transmitter position. */
data class ReceiverFix(val latitude: Double, val longitude: Double, val accuracyM: Double, val timestamp: Long) {
    fun usableAt(capturedAt: Long) = latitude in -90.0..90.0 && longitude in -180.0..180.0 &&
        accuracyM in 0.0..100.0 && kotlin.math.abs(capturedAt - timestamp) <= 30_000L

    companion object {
        @android.annotation.SuppressLint("MissingPermission")
        fun recent(context: android.content.Context, capturedAt: Long): ReceiverFix? {
            val manager = context.getSystemService(android.location.LocationManager::class.java) ?: return null
            val elapsed = android.os.SystemClock.elapsedRealtimeNanos()
            return listOf(android.location.LocationManager.GPS_PROVIDER, android.location.LocationManager.NETWORK_PROVIDER)
                .mapNotNull { provider -> runCatching { manager.getLastKnownLocation(provider) }.getOrNull() }
                .filter { it.hasAccuracy() && elapsed - it.elapsedRealtimeNanos in 0..30_000_000_000L }
                .map { ReceiverFix(it.latitude, it.longitude, it.accuracy.toDouble(), it.time) }
                .filter { it.usableAt(capturedAt) }.minByOrNull { it.accuracyM }
        }
    }
}

internal fun CellTower.usableRadio(): Boolean = cid > 0 && validCid(cid) &&
    signalStrength in -160..-1 && networkType != NetworkType.UNKNOWN && lacTac in 0 until Int.MAX_VALUE &&
    (if (networkType == NetworkType.CDMA) mnc in 0 until Int.MAX_VALUE else mcc in 1..999 && mnc in 0..999)
