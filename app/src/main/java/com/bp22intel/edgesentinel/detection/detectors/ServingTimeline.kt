package com.bp22intel.edgesentinel.detection.detectors

import com.bp22intel.edgesentinel.domain.model.CellTower
import com.bp22intel.edgesentinel.domain.model.NetworkType
import com.bp22intel.edgesentinel.sensor.usableRadio

/** Unknown roaming is not evidence of a domestic network. */
data class ServingContext(val subscriptionId: Int = -1, val roaming: Boolean? = null, val nsa: Boolean = false)

internal data class ServingFrame(
    val context: ServingContext,
    val current: CellTower,
    val previous: CellTower?,
    val intervals: List<CellTower>
)

/** Only primary registered snapshots enter the timeline. Never seed it from the tower inventory. */
internal class ServingTimeline {
    private val subscriptions = linkedMapOf<Int, ArrayDeque<CellTower>>()

    @Synchronized
    fun observe(cells: List<CellTower>, context: ServingContext, now: Long = System.currentTimeMillis()): ServingFrame? {
        val registered = cells.filter { it.isRegistered && it.usableRadio() && now - it.lastSeen in 0..60_000L }
        val serving = if (context.nsa) registered.singleOrNull { it.networkType == NetworkType.LTE }
            else registered.singleOrNull()
        serving ?: return null
        val history = subscriptions.getOrPut(context.subscriptionId) { ArrayDeque() }
        if (subscriptions.size > 8) subscriptions.remove(subscriptions.keys.first())
        val last = history.lastOrNull()
        if (last != null && serving.lastSeen <= last.lastSeen) return null
        if (last != null && (serving.lastSeen - last.lastSeen > 120_000 || last.mcc != serving.mcc ||
                last.mnc != serving.mnc || context.nsa && last.networkType == NetworkType.NR)) history.clear()
        val prior = history.lastOrNull()
        val same = prior?.identity == serving.identity
        if (same) history.removeLast()
        val sample = serving.copy(firstSeen = if (same) prior!!.firstSeen else serving.lastSeen)
        history.addLast(sample)
        while (history.size > 128 || sample.lastSeen - history.first().lastSeen > 600_000) history.removeFirst()
        return ServingFrame(context, sample, prior?.takeUnless { same }, history.toList())
    }
}
