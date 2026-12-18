package com.bp22intel.edgesentinel.travel

/** Synchronous invalidation only. Do not flush dirty records back to Room. */
class WipeCacheRegistry(
    private val monitor: com.bp22intel.edgesentinel.detection.wifi.WifiMonitor,
    private vararg val resets: () -> Unit
) {
    fun clear() {
        monitor.resetHistory()
        resets.forEach { it() }
    }
}
