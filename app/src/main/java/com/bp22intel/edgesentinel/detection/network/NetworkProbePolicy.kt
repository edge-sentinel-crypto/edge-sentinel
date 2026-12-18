package com.bp22intel.edgesentinel.detection.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network

enum class ProbeStatus { PASS, SUSPICIOUS, INCONCLUSIVE, DISABLED_BY_OPSEC }

internal fun aggregateStatus(statuses: List<ProbeStatus>) = when {
    ProbeStatus.SUSPICIOUS in statuses -> ProbeStatus.SUSPICIOUS
    ProbeStatus.DISABLED_BY_OPSEC in statuses -> ProbeStatus.DISABLED_BY_OPSEC
    statuses.isEmpty() || ProbeStatus.INCONCLUSIVE in statuses -> ProbeStatus.INCONCLUSIVE
    else -> ProbeStatus.PASS
}

/** Scope one batch to the selected default network, including VPN. Never fall back to another route. */
object NetworkProbePolicy {
    @Volatile var networkQuietMode = true
    val unavailable get() = if (networkQuietMode) ProbeStatus.DISABLED_BY_OPSEC else ProbeStatus.INCONCLUSIVE
    fun capture(context: Context): ProbeRoute? {
        if (networkQuietMode) return null
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        return manager.activeNetwork?.let { ProbeRoute(manager, it) }
    }
}

class ProbeRoute internal constructor(private val manager: ConnectivityManager, val network: Network) {
    fun valid() = !NetworkProbePolicy.networkQuietMode && manager.activeNetwork == network
    fun requireActive() = check(valid()) { "Probe route changed or disabled" }
}
