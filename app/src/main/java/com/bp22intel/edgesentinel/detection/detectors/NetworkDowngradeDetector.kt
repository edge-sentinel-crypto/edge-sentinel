package com.bp22intel.edgesentinel.detection.detectors

import com.bp22intel.edgesentinel.domain.model.*
import com.bp22intel.edgesentinel.sensor.usableRadio
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class NetworkDowngradeDetector @Inject constructor() : ThreatDetector {
    override val type = ThreatType.NETWORK_DOWNGRADE
    private val timeline = ServingTimeline()

    override suspend fun analyze(cells: List<CellTower>, history: List<CellTower>): DetectionResult? {
        val edge = analyzeTransition(timeline.observe(cells, ServingContext()))
        if (edge != null) return edge
        // Legacy standalone API also surfaces 2G exposure. This is not a transition,
        // cannot enter burst scoring, and is not used by the production scan engine.
        val valid = cells.filter { it.usableRadio() }
        val cell = valid.singleOrNull { it.isRegistered } ?: valid.maxByOrNull { it.signalStrength } ?: return null
        if (cell.networkType != NetworkType.GSM || history.none { it.networkType == NetworkType.LTE &&
                it.mcc == cell.mcc && it.mnc == cell.mnc && it.usableRadio() }) return null
        return DetectionResult(type, 3.0, Confidence.LOW, "Legacy GSM visible, prior serving RAT unknown",
            mapOf("downgrade_${cell.cid}" to "unconfirmed", "transition" to "false", "toNetwork" to "GSM"))
    }

    internal fun analyzeTransition(frame: ServingFrame?): DetectionResult? {
        val before = frame?.previous ?: return null
        val cell = frame.current
        val steps = rank(before) - rank(cell)
        if (steps <= 0) return null
        var score = 1.5 * steps
        val details = mutableMapOf("downgrade_${cell.cid}" to "$steps generations",
            "fromNetwork" to before.networkType.name, "toNetwork" to cell.networkType.name,
            "transition" to "true", "cid" to cell.cid.toString(), "mcc" to cell.mcc.toString(),
            "mnc" to cell.mnc.toString(), "lac" to cell.lacTac.toString(), "radio" to cell.radio,
            "roaming" to (frame.context.roaming?.toString() ?: "unknown"),
            "lineageId" to "rat:${frame.context.subscriptionId}:${cell.lastSeen}")
        val elapsed = cell.lastSeen - before.lastSeen
        if (elapsed in 1..30_000L) {
            details["speed_${cell.cid}"] = "${elapsed}ms"
            score *= if (elapsed <= 5000) 1.8 else 1.3
        }
        // Count only completed downward edges with a recovery to the prior rank.
        var recovery = -1
        var drops = 0
        for ((a, b) in frame.intervals.zipWithNext()) {
            if (rank(a) >= recovery && rank(a) > rank(b)) {
                drops++
                recovery = rank(a)
            }
        }
        if (drops >= 3) {
            score += 0.5 * (drops - 2)
            details["downgrade_frequency"] = drops.toString()
        }
        if (frame.context.roaming == true) score *= 0.5
        return DetectionResult(type, score.coerceAtMost(10.0), when {
            score >= 6 -> Confidence.HIGH
            score >= 3 -> Confidence.MEDIUM
            else -> Confidence.LOW
        }, "Serving network changed from ${before.radio} to ${cell.radio}", details)
    }

    private fun rank(cell: CellTower) = when (cell.networkType) {
        NetworkType.NR -> 3
        NetworkType.LTE -> 2
        NetworkType.WCDMA -> 1
        NetworkType.GSM, NetworkType.CDMA -> 0
        NetworkType.UNKNOWN -> -1
    }

    internal fun isUsableSignal(dbm: Int) = dbm in -160..-1
}
