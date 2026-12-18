package com.bp22intel.edgesentinel.fusion

import com.bp22intel.edgesentinel.detection.bluetooth.BleAlertManager
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import org.json.JSONObject
import java.util.Locale

/** Normalize at the boundary, including legacy stored names. Unknown custom rules still work. */
enum class FusionEvent {
    NETWORK_DOWNGRADE, EVIL_TWIN, VPN_DROP, SILENT_SMS, NEW_TOWER, SIGNAL_SPIKE,
    ROGUE_AP, DNS_HIJACK, TLS_MITM, TRACKER_DETECTED, TOWER_CHANGE, FAKE_BTS;

    companion object {
        fun canonical(raw: String): String = when (val key = raw.trim().uppercase(Locale.ROOT)) {
            "KNOWN_TRACKER_DETECTED", "PERSISTENT_FOLLOWER" -> TRACKER_DETECTED.name
            "TRACKING_PATTERN" -> TOWER_CHANGE.name
            "DNS_NXDOMAIN_HIJACK" -> DNS_HIJACK.name
            else -> key
        }
    }
}

/** One alert yields one primary observation. Labels are facets, not new witnesses. */
fun Alert.asFusionEvent(score: Double = when (severity) {
    ThreatLevel.THREAT -> 0.9
    ThreatLevel.SUSPICIOUS -> 0.5
    ThreatLevel.CLEAR -> 0.1
}): ActiveDetection {
    val evidence = if (detailsJson.isBlank() || detailsJson.trim() == "{}") emptyMap() else runCatching {
        val json = JSONObject(detailsJson)
        json.keys().asSequence().associateWith { json.optString(it) }
    }.getOrDefault(emptyMap())
    return projectCellularEvidence(score, evidence)
}

internal fun Alert.projectCellularEvidence(score: Double, evidence: Map<String, String>): ActiveDetection {
    val keys = evidence.keys
    val facets = buildSet {
        if (keys.any { it.startsWith("unknown_cid_") || it.startsWith("nr_unknown_nci_") }) add(FusionEvent.NEW_TOWER.name)
        if (keys.any { it.startsWith("strong_signal_") || it.startsWith("signal_anomaly_") ||
                it.startsWith("nr_signal_jump") || it.startsWith("nr_strong_signal_") }) add(FusionEvent.SIGNAL_SPIKE.name)
    }
    val key = if (id > 0) "alert:$id" else "cellular:$timestamp:${threatType.name}:${targetKey.orEmpty()}"
    return ActiveDetection(SensorCategory.CELLULAR, threatType.name, summary, score, timestamp,
        evidence["receiverLatitude"]?.toDoubleOrNull()?.takeIf { it.isFinite() },
        evidence["receiverLongitude"]?.toDoubleOrNull()?.takeIf { it.isFinite() },
        targetKey = targetKey, eventId = key,
        lineageId = evidence["lineageId"]?.takeIf { it.isNotBlank() } ?: key,
        facets = facets, primary = threatType.name != "COMPOUND_PATTERN" && evidence["protocolOnly"] != "true",
        receiverAccuracyM = evidence["receiverAccuracyM"]?.toDoubleOrNull()?.takeIf { it.isFinite() })
}

fun com.bp22intel.edgesentinel.detection.wifi.WifiDetectionResult.asFusionEvent(
    snapshot: com.bp22intel.edgesentinel.detection.wifi.WifiScanSnapshot
): ActiveDetection {
    val fix = snapshot.receiverFix?.takeIf { it.usableAt(snapshot.timestamp) }
    val target = involvedAps.singleOrNull()?.let { "bssid:${it.bssid.uppercase(Locale.ROOT)}" }
        ?: involvedAps.map { it.ssid }.distinct().singleOrNull()?.let { "ssid:$it" }
    return ActiveDetection(SensorCategory.WIFI, threatType.name, summary, (score / 4.0).coerceIn(0.0, 1.0),
        snapshot.timestamp, fix?.latitude, fix?.longitude, target, receiverAccuracyM = fix?.accuracyM,
        facets = if (details.containsKey("security_mismatch") || details.containsKey("trusted_anomaly"))
            setOf("WIFI_SECURITY_DOWNGRADE") else emptySet())
}

internal fun BleAlertManager.BleAlert.asFusionEvent() = ActiveDetection(
    SensorCategory.BLUETOOTH, type.name, summary, confidence.toDouble().coerceAtMost(1.0),
    deviceEntity.lastSeen, targetKey = "ble:${deviceEntity.macAddress}"
)

internal fun dnsHijackEvent(domain: String, timestamp: Long) = ActiveDetection(
    SensorCategory.NETWORK, FusionEvent.DNS_HIJACK.name, "DNS hijack detected for $domain", 0.8, timestamp
)

internal fun tlsMitmEvent(endpoint: String, timestamp: Long) = ActiveDetection(
    SensorCategory.NETWORK, FusionEvent.TLS_MITM.name, "TLS certificate validation failed for $endpoint",
    0.9, timestamp, targetKey = "tls:$endpoint"
)

internal fun vpnDropEvent(timestamp: Long) = ActiveDetection(
    SensorCategory.NETWORK, FusionEvent.VPN_DROP.name, "VPN connection dropped", 0.7, timestamp
)
