package com.bp22intel.edgesentinel.mesh

import com.bp22intel.edgesentinel.domain.model.*

data class MeshAlert(val messageId: String, val deviceId: String, val timestamp: Long, val threatType: ThreatType,
    val severity: ThreatLevel, val identity: TowerIdentity) {
    val summary get() = "${severity.label}: ${identity.radio} ${identity.mcc}/${identity.mnc} CID ${identity.cid}"
}

class MeshAlertAggregator {
    data class CorrelatedAlert(val identity: TowerIdentity, val threatType: ThreatType, val firstSeen: Long, val peerCount: Int) {
        val cellCid get() = identity.cid
        val isCorroborated get() = peerCount >= 2
    }
    private val recent = linkedMapOf<String, MeshAlert>()
    fun receive(sample: CooperativeObservation): Boolean {
        if (recent.containsKey(sample.id)) return false
        recent[sample.id] = MeshAlert(sample.id, sample.deviceId, sample.timestamp, sample.type, sample.severity, sample.identity)
        if (recent.size > 200) recent.remove(recent.keys.first())
        return true
    }
    fun snapshot(now: Long): Pair<List<MeshAlert>, List<CorrelatedAlert>> {
        recent.entries.removeAll { it.value.timestamp !in (now - 120_000)..(now + 5000) }
        val alerts = recent.values.sortedByDescending { it.timestamp }
        val groups = alerts.filter { it.timestamp >= now - 60_000 }.groupBy { it.identity to it.threatType }
        return alerts to groups.map { (key, group) ->
            CorrelatedAlert(key.first, key.second, group.minOf { it.timestamp }, group.distinctBy { it.deviceId }.size)
        }
    }
    fun clear() = recent.clear()
}
