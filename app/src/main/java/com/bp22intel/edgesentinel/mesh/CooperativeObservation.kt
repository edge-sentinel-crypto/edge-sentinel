package com.bp22intel.edgesentinel.mesh

import com.bp22intel.edgesentinel.domain.model.*
import com.bp22intel.edgesentinel.detection.geo.targetIdentity
import com.bp22intel.edgesentinel.sensor.ReceiverFix
import org.json.JSONObject
import java.nio.ByteBuffer
import kotlin.math.roundToInt

data class CooperativeObservation(
    val deviceId: String, val timestamp: Long, val latCoarse: Double, val lngCoarse: Double,
    val identity: TowerIdentity, val rsrp: Int, val type: ThreatType, val severity: ThreatLevel
) {
    val mcc get() = identity.mcc
    val mnc get() = identity.mnc
    val threatType get() = type.name
    val id get() = "$deviceId:${identity.key}:$timestamp:$type"
    // Millidegrees, not precise fixes. No JSON, operator name, device identifiers or message text.
    internal fun encode(): ByteArray = ByteBuffer.allocate(40).putLong(timestamp)
        .putInt((latCoarse * 1000).roundToInt()).putInt((lngCoarse * 1000).roundToInt())
        .putInt(identity.mcc).putInt(identity.mnc).putInt(identity.area).putLong(identity.cid)
        .put(radios.indexOf(identity.radio).toByte()).put(rsrp.unaryMinus().toByte())
        .put(type.ordinal.toByte()).put(severity.ordinal.toByte()).array()
    companion object {
        private val radios = listOf("GSM", "UMTS", "LTE", "NR", "CDMA")
        internal fun fromAlert(alert: Alert, now: Long): CooperativeObservation? = runCatching {
            val identity = alert.targetIdentity() ?: return null
            if (alert.targetKey != identity.key || alert.acknowledged) return null
            val details = JSONObject(alert.detailsJson)
            val observed = details.getLong("observedAt")
            val fix = ReceiverFix(details.getDouble("receiverLatitude"), details.getDouble("receiverLongitude"),
                details.getDouble("receiverAccuracyM"), details.getLong("fixAt"))
            if (!fix.usableAt(observed) || !fix.usableAt(alert.timestamp)) return null
            val sample = CooperativeObservation("local", observed, fix.latitude, fix.longitude, identity,
                details.getInt("signalStrength"), alert.threatType, alert.severity)
            decode(sample.encode(), "local", now)
        }.getOrNull()
        internal fun decode(bytes: ByteArray, peer: String, now: Long): CooperativeObservation? {
            if (bytes.size != 40) return null
            val b = ByteBuffer.wrap(bytes)
            val time = b.long
            val lat = b.int / 1000.0
            val lon = b.int / 1000.0
            val mcc = b.int; val mnc = b.int; val area = b.int; val cid = b.long
            val radio = radios.getOrNull(b.get().toInt()) ?: return null
            val signal = -(b.get().toInt() and 255)
            val type = ThreatType.entries.getOrNull(b.get().toInt()) ?: return null
            val severity = ThreatLevel.entries.getOrNull(b.get().toInt()) ?: return null
            if (time !in (now - 120_000)..(now + 5_000) || lat !in -90.0..90.0 || lon !in -180.0..180.0 ||
                mcc !in 1..999 || mnc !in 0..999 || area !in 0 until Int.MAX_VALUE || cid <= 0 || !validCid(cid) ||
                signal !in -160..-1 || severity == ThreatLevel.CLEAR) return null
            return CooperativeObservation(peer, time, lat, lon, TowerIdentity(radio, mcc, mnc, area, cid), signal, type, severity)
        }
    }
}

data class CooperativeTrilateration(
    val identity: TowerIdentity, val observations: List<CooperativeObservation>,
    val estimatedLat: Double?, val estimatedLng: Double?, val estimatedAccuracyM: Double?
) {
    val cellId get() = identity.cid
    val participatingDevices get() = observations.size
    val hasEstimate get() = estimatedLat != null && estimatedLng != null
    val accuracyLabel get() = if (hasEstimate) "Uncalibrated estimate" else "Insufficient geometry"
}
