package com.bp22intel.edgesentinel.service

import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.domain.model.*
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

// A Long row ID is the durable identity. A request code must also be unique for
// concurrent notifications, even when two Long values have identical hash codes.
private val nextRequestCode = AtomicInteger()

internal class ScanNotification(val alert: Alert) {
    init { require(alert.id > 0) { "Notification requires a persisted alert" } }
    val notificationId = nextRequestCode.incrementAndGet()
    val tag = "alert:${alert.id}"
    val link = "edgesentinel://alert_detail/${alert.id}"
}

internal suspend fun persistScanAlert(alert: Alert, insert: suspend (Alert) -> Long): ScanNotification =
    ScanNotification(alert.copy(id = insert(alert)))

/** A serving cell is context, not necessarily the target of a multi-cell detection. */
internal suspend fun buildScanAlert(
    result: DetectionResult, severity: ThreatLevel, timestamp: Long, saved: List<CellTower>,
    moving: Boolean, motion: String, towers: KnownTowerDao? = null
): Alert {
    val details = JSONObject(result.details)
    val reported = details.optLong("cid", details.optLong("cellId", -1))
    val target = if (details.optBoolean("targetUnresolved")) null else if (reported >= 0) saved.singleOrNull {
        it.cid == reported && it.mcc == details.optInt("mcc", it.mcc) &&
            it.mnc == details.optInt("mnc", it.mnc) && it.lacTac == details.optInt("lac", it.lacTac) &&
            it.radio == normalizeRadio(details.optString("radio", details.optString("networkType", it.radio)))
    } else saved.singleOrNull()
    if (target == null) details.put("targetUnresolved", true)
    for (key in listOf("receiverLatitude", "receiverLongitude", "receiverAccuracyM", "compound_confidence")) {
        result.details[key]?.toDoubleOrNull()?.takeIf { it.isFinite() }?.let { details.put(key, it) }
    }
    for (key in listOf("lacChanges", "failure_count")) {
        result.details[key]?.toIntOrNull()?.let { details.put(key, it) }
    }
    for (key in listOf("from5G", "observedFailure", "protocolOnly", "cipherConfirmed")) {
        result.details[key]?.toBooleanStrictOrNull()?.let { details.put(key, it) }
    }
    val context = target ?: saved.singleOrNull { it.isRegistered }
    context?.let { cell ->
        if (target != null || reported < 0) {
            details.put("cellId", cell.cid).put("cid", cell.cid).put("lac", cell.lacTac)
                .put("mcc", cell.mcc).put("mnc", cell.mnc).put("signalStrength", cell.signalStrength)
                .put("networkType", cell.networkType.name).put("radio", cell.radio)
            if (!details.has("latitude")) {
                towers?.findTower(cell.mcc, cell.mnc, cell.lacTac, cell.cid, cell.radio)?.let {
                    details.put("latitude", it.latitude).put("longitude", it.longitude)
                        .put("towerRange", it.range).put("accuracyMeters", it.range.coerceAtLeast(200))
                }
            }
        }
    }
    target?.let { details.put("observedAt", it.lastSeen) }
    details.put("nearbyTowerCount", saved.size).put("isMoving", moving).put("motionState", motion)
    return Alert(timestamp = timestamp, threatType = result.threatType, severity = severity,
        confidence = result.confidence, summary = result.summary, detailsJson = details.toString(),
        cellId = context?.id?.takeIf { it > 0 }, targetKey = target?.identity?.key)
}
