package com.bp22intel.edgesentinel.service

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.SystemClock
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.*
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.detection.network.NetworkProbePolicy
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import javax.inject.Inject
import javax.inject.Singleton

/** Synchronous boot policy. No component may open a network route before this is loaded. */
object FieldPolicy {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("field_privacy", Context.MODE_PRIVATE)
    val quiet = MutableStateFlow(true)
    val redact = MutableStateFlow(true)
    val secure = MutableStateFlow(true)
    private val selected = MutableStateFlow(ScanProfile.BALANCED)
    private var deadline = 0L
    private var elapsedDeadline = 0L
    fun load(ctx: Context) {
        val p = prefs(ctx)
        NetworkProbePolicy.networkQuietMode = p.getBoolean("quiet", true)
        quiet.value = NetworkProbePolicy.networkQuietMode
        secure.value = p.getBoolean("secure", true)
        redact.value = p.getBoolean("redact", true)
        deadline = p.getLong("until", 0)
        elapsedDeadline = p.getLong("elapsedUntil", 0)
        selected.value = ScanProfile.entries.find { it.name == p.getString("profile", null) } ?: ScanProfile.BALANCED
    }
    fun setQuiet(ctx: Context, value: Boolean) {
        NetworkProbePolicy.networkQuietMode = value
        quiet.value = value
        prefs(ctx).edit().putBoolean("quiet", value).apply()
        com.bp22intel.edgesentinel.ui.map.OfflineMbtilesManager.updateMaps()
    }
    fun setSecure(ctx: Context, value: Boolean) {
        secure.value = value
        prefs(ctx).edit().putBoolean("secure", value).apply()
    }
    fun setRedact(ctx: Context, value: Boolean) {
        redact.value = value
        prefs(ctx).edit().putBoolean("redact", value).apply()
    }
    fun select(ctx: Context, profile: ScanProfile) {
        deadline = System.currentTimeMillis() + HIGH_MS
        elapsedDeadline = SystemClock.elapsedRealtime() + HIGH_MS
        prefs(ctx).edit().putString("profile", profile.name).putLong("until", deadline)
            .putLong("elapsedUntil", elapsedDeadline).apply()
        selected.value = profile
    }
    private const val HIGH_MS = 900_000L
    fun effective(): ScanProfile = if (selected.value == ScanProfile.HIGH_COVERAGE &&
        (deadline - System.currentTimeMillis() !in 1..HIGH_MS || elapsedDeadline - SystemClock.elapsedRealtime() !in 1..HIGH_MS))
        ScanProfile.BALANCED else selected.value
    fun activeProfile(context: Context): ScanProfile {
        val power = context.getSystemService(android.os.PowerManager::class.java)
        val battery = context.getSystemService(android.os.BatteryManager::class.java)
            ?.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
        val hot = android.os.Build.VERSION.SDK_INT >= 29 &&
            power.currentThermalStatus >= android.os.PowerManager.THERMAL_STATUS_SEVERE
        return if (power.isPowerSaveMode || battery in 0..19 || hot) ScanProfile.BATTERY_SAVER else effective()
    }
    suspend fun waitForRadio(context: Context, wifi: Boolean) {
        val start = SystemClock.elapsedRealtime()
        while (true) {
            val p = activeProfile(context)
            val target = if (wifi) p.wifiMs else p.blePauseMs
            val remaining = target - (SystemClock.elapsedRealtime() - start)
            if (remaining <= 0) return
            delay(minOf(remaining, 10_000L))
        }
    }
    @OptIn(ExperimentalCoroutinesApi::class)
    val profile = selected.transformLatest { while (true) { emit(effective()); delay(5_000) } }.distinctUntilChanged()
}

enum class ScanProfile(val label: String, val scanMs: Long, val probeMs: Long, val wifiMs: Long, val blePauseMs: Long) {
    BALANCED("Balanced", 120_000, 300_000, 60_000, 50_000),
    BATTERY_SAVER("Battery saver", 600_000, 1_800_000, 300_000, 170_000),
    HIGH_COVERAGE("High coverage (15 min)", 15_000, 90_000, 30_000, 20_000)
}

enum class Diagnostic { START_REQUESTED, START_DENIED, STARTED, USER_STOP, NOTIFICATION_ERROR, SERVICE_STOP, LOCATION_GRANTED,
    LOCATION_DENIED, SCAN_OK, SCAN_ERROR, PROBE_ERROR, PROBES_DISABLED, WORKER_SKIPPED, COVERAGE_STALE, COVERAGE_PARTIAL }

@Singleton
class DiagnosticTimeline @Inject constructor() {
    private val ring = ArrayDeque<String>()
    @Synchronized fun record(event: Diagnostic) {
        if (ring.size == 128) ring.removeFirst()
        ring.addLast("${System.currentTimeMillis()} ${event.name}")
    }
    @Synchronized fun preview() = ring.joinToString("\n").ifEmpty { "No diagnostic events this session." }
    @Synchronized fun clear() = ring.clear()
}

@Singleton
class MonitoringPolicy @Inject constructor(
    @ApplicationContext private val context: Context,
    private val store: DataStore<Preferences>, private val timeline: DiagnosticTimeline,
    private val scope: CoroutineScope
) {
    private val key = booleanPreferencesKey("monitoring_enabled")
    private val mutex = Mutex()
    val enabled = store.data.map { it[key] ?: true }.distinctUntilChanged()
    val message = MutableStateFlow<String?>(null)
    private var granted: Boolean? = null
    fun permitted() = context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
    suspend fun allowed(): Boolean = !WipeInProgress.isActive && !MonitoringService.isAutoStartDisabled(context) &&
        !com.bp22intel.edgesentinel.travel.PendingPanicWipe.pending(context) && enabled.first()
    fun set(enabled: Boolean) = reconcile(true, enabled)
    fun reconcile(visible: Boolean, choice: Boolean? = null) = scope.launch(Dispatchers.Main.immediate) {
        mutex.withLock {
            if (WipeInProgress.isActive) return@launch
            try {
                if (choice != null) {
                    store.edit { it[key] = choice }
                    if (choice) MonitoringService.clearAutoStartSuppression(context)
                    else timeline.record(Diagnostic.USER_STOP)
                }
                val fine = permitted()
                if (granted != fine) timeline.record(if (fine) Diagnostic.LOCATION_GRANTED else Diagnostic.LOCATION_DENIED)
                granted = fine
                message.value = null
                if (!allowed()) {
                    ScanWorker.cancel(context)
                    context.stopService(android.content.Intent(context, MonitoringService::class.java))
                } else {
                    ScanWorker.enqueue(context)
                    if (!fine) {
                        message.value = "Monitoring needs precise location. Grant it in Permissions."
                        context.stopService(android.content.Intent(context, MonitoringService::class.java))
                    } else if (visible && (!MonitoringService.isRunning.value || choice == true)) {
                        timeline.record(Diagnostic.START_REQUESTED)
                        MonitoringService.start(context)
                    }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { startDenied() }
        }
    }
    fun startDenied() {
        timeline.record(Diagnostic.START_DENIED)
        message.value = "Monitoring could not start. Check permissions and retry."
    }
}
