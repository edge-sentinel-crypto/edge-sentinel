package com.bp22intel.edgesentinel.service

import android.content.Context
import android.os.SystemClock
import androidx.glance.appwidget.updateAll
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.dao.AlertDao
import com.bp22intel.edgesentinel.domain.model.*
import com.bp22intel.edgesentinel.fusion.SensorFusionEngine
import com.bp22intel.edgesentinel.sensor.*
import com.bp22intel.edgesentinel.widget.ThreatStatusWidget
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import javax.inject.Inject
import javax.inject.Singleton

data class StatusSnapshot(val status: String = "UNKNOWN", val monitoringActive: Boolean = false,
    val activeAlertCount: Int = 0, val updatedAtMs: Long = 0, val coverageSummary: String = "No current scan") {
    fun fresh(now: Long) = updatedAtMs > 0 && now - updatedAtMs in 0..660_000L
    companion object {
        const val PREFS = "widget_status"
        fun read(context: Context): StatusSnapshot {
            val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            return StatusSnapshot(p.getString("status", null) ?: "UNKNOWN", p.getBoolean("monitoringActive", false),
                p.getInt("activeAlertCount", 0), p.getLong("updatedAtMs", 0), p.getString("coverageSummary", null) ?: "Unknown")
                .takeIf { it.fresh(System.currentTimeMillis()) && !WipeInProgress.isActive } ?: StatusSnapshot()
        }
        val revision = MutableStateFlow(0L)
    }
}

@Singleton
class LiveStatus @Inject constructor(@ApplicationContext private val context: Context, private val dao: AlertDao,
    private val fusion: SensorFusionEngine, private val scope: CoroutineScope, private val timeline: DiagnosticTimeline) {
    val status = MutableStateFlow(StatusSnapshot())
    val sensors = MutableStateFlow<List<SensorCoverageState>>(emptyList())
    val serving = MutableStateFlow<CellTower?>(null)
    private var active = false
    private var count = 0
    private var peak = false
    private var verdict: ThreatLevel? = null
    private var timestamp = System.currentTimeMillis()
    private var failed = false
    fun observe() {
        scope.launch {
            combine(WipeInProgress.guard(dao.getUnacknowledgedCount()), WipeInProgress.guard(dao.hasOpenThreat()),
                fusion.currentAssessment) { n, critical, _ -> n to critical }
                .retryWhen { _, _ -> delay(5_000); !WipeInProgress.panicActive }
                .collect { (n, critical) -> synchronized(this@LiveStatus) {
                    if (!WipeInProgress.isActive) { count = n; peak = critical; publish() }
                } }
        }
        scope.launch { status.collect { snapshot ->
            val safe = if (WipeInProgress.isActive) StatusSnapshot() else snapshot
            context.getSharedPreferences(StatusSnapshot.PREFS, Context.MODE_PRIVATE).edit()
                .putString("status", safe.status).putBoolean("monitoringActive", safe.monitoringActive)
                .putInt("activeAlertCount", safe.activeAlertCount).putLong("updatedAtMs", safe.updatedAtMs)
                .putString("coverageSummary", safe.coverageSummary).commit()
            StatusSnapshot.revision.value++
            try { ThreatStatusWidget().updateAll(context) } catch (e: CancellationException) { throw e } catch (_: Exception) { }
        } }
    }
    @Synchronized fun reset() {
        timeline.clear(); count = 0; peak = false; verdict = null; failed = false; timestamp = 0
        serving.value = null; sensors.value = emptyList(); status.value = StatusSnapshot()
    }
    @Synchronized fun running(on: Boolean) {
        active = on; verdict = null; failed = false; timestamp = System.currentTimeMillis()
        sensors.value = emptyList(); serving.value = null
        timeline.record(if (on) Diagnostic.STARTED else Diagnostic.SERVICE_STOP)
        publish()
    }
    @Synchronized fun scanned(level: ThreatLevel?, cell: CellTower?, coverage: SensorCoverageState, gps: SensorCoverageState) {
        timestamp = System.currentTimeMillis(); verdict = level; failed = level == null; serving.value = cell
        timeline.record(if (failed) Diagnostic.SCAN_ERROR else Diagnostic.SCAN_OK)
        update(coverage, gps)
    }
    @Synchronized fun update(vararg states: SensorCoverageState) {
        if (WipeInProgress.isActive) return
        val merged = (sensors.value + states).associateBy { it.sensor }
        val now = SystemClock.elapsedRealtime()
        sensors.value = SensorSource.entries.map { source ->
            val ttl = when (source) {
                SensorSource.GPS -> 30_000L
                SensorSource.NETWORK -> FieldPolicy.effective().probeMs + 60_000L
                SensorSource.CELLULAR -> 120_000L
                else -> 120_000L
            }
            (merged[source] ?: SensorCoverageState(source, Coverage.UNAVAILABLE)).at(now, ttl)
        }
        publish()
    }
    private fun publish() {
        val list = sensors.value
        val cell = list.find { it.sensor == SensorSource.CELLULAR }?.state
        val fused = fusion.currentAssessment.value
        val summary = when {
            failed -> "Scan failed: ${cell ?: Coverage.UNAVAILABLE}"
            verdict == null -> if (active) "Starting checks" else "Monitoring off"
            cell != Coverage.ACTIVE -> "Cellular ${cell ?: Coverage.UNAVAILABLE}"
            else -> "${list.count { it.state == Coverage.ACTIVE }}/${SensorSource.entries.size} active | ${if (verdict == ThreatLevel.CLEAR) "No cell findings" else "Cell finding"}"
        }
        val label = when {
            peak || verdict == ThreatLevel.THREAT || fused.overallLevel.ordinal_rank >= 2 -> "THREAT"
            count > 0 || fused.activeThreatCount > 0 || verdict == ThreatLevel.SUSPICIOUS -> "WARNING"
            !active -> "INACTIVE"
            failed || cell != Coverage.ACTIVE || verdict == null -> "UNKNOWN"
            list.any { it.state != Coverage.ACTIVE } -> "PARTIAL"
            else -> "NO FINDINGS"
        }
        if (status.value.coverageSummary != summary && cell == Coverage.STALE) timeline.record(Diagnostic.COVERAGE_STALE)
        if (status.value.status != label && label == "PARTIAL") timeline.record(Diagnostic.COVERAGE_PARTIAL)
        status.value = StatusSnapshot(label, active, count, timestamp, summary)
    }
}
