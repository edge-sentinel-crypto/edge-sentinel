package com.bp22intel.edgesentinel.mesh

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Looper
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.detection.geo.ThreatGeolocation
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.sensor.ReceiverFix
import com.bp22intel.edgesentinel.service.FieldPolicy
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import javax.inject.Inject
import javax.inject.Singleton

/** Main-thread owner. Service lifetime is independent of either navigation destination. */
@Singleton
class MeshSessionController @Inject constructor(@ApplicationContext private val context: Context,
    private val alerts: AlertRepository, geo: ThreatGeolocation, store: DataStore<Preferences>, private val scope: CoroutineScope) {
    val enabled = store.data.map { it[booleanPreferencesKey("cooperative_localization_enabled")] ?: false }
        .stateIn(scope, SharingStarted.Eagerly, false)
    private val ui = MutableStateFlow(MeshUiState())
    val uiState = ui.asStateFlow()
    private val peers = mutableMapOf<String, MeshViewModel.PeerInfo>()
    private val keys = linkedMapOf<Int, PeerChannel>()
    private val localization = CooperativeLocalizationManager(geo)
    private val aggregator = MeshAlertAggregator()
    private var server: MeshBleServer? = null
    private var discovery: MeshDiscovery? = null
    private var maintenance: Job? = null
    private var samples = emptyList<CooperativeObservation>()
    private val cursor = mutableMapOf<String, Int>()
    @Volatile private var generation = 0L
    private var requested = false
    private val locationManager get() = context.getSystemService(LocationManager::class.java)
    private val listener = object : LocationListener {
        override fun onLocationChanged(location: Location) = Unit
        @Deprecated("Legacy callback") override fun onStatusChanged(provider: String?, status: Int, extras: android.os.Bundle?) = Unit
        override fun onProviderEnabled(provider: String) = Unit
        override fun onProviderDisabled(provider: String) = Unit
    }
    private var visible = 0
    @SuppressLint("MissingPermission")
    fun show() {
        if (++visible != 1) return
        for (provider in listOf(LocationManager.NETWORK_PROVIDER, LocationManager.GPS_PROVIDER)) runCatching {
            locationManager.requestLocationUpdates(provider, 10_000L, 5f, listener, Looper.getMainLooper())
        }
    }
    fun hide() {
        if (--visible == 0) runCatching { locationManager.removeUpdates(listener) }
    }
    fun location(): ReceiverFix? {
        val now = System.currentTimeMillis()
        return ui.value.receiverFix(current(generation), now) { ReceiverFix.recent(context, now) }
    }
    init {
        scope.launch(Dispatchers.Main.immediate) {
            combine(FieldPolicy.quiet, enabled) { quiet, allowed -> quiet || !allowed }.collect {
                if (it && (requested || keys.isNotEmpty())) stop()
            }
        }
    }
    fun invite() = MeshProtocol.invite()
    fun enroll(value: String, creator: Boolean) {
        if (requested) return
        val code = value.trim().lowercase()
        if (!enabled.value || FieldPolicy.quiet.value || WipeInProgress.isActive) {
            ui.value = MeshUiState(error = "Enable cooperative localization and turn off Network-Quiet in Settings."); return
        }
        if (!Regex("[0-9a-f]{32}").matches(code) || code.toSet().size < 6 || code.hashCode() in keys || keys.size >= 8) {
            ui.value = ui.value.copy(error = "Use a new generated pairing code for each peer (maximum eight).")
            return
        }
        keys[code.hashCode()] = PeerChannel(code, creator)
        ui.value = MeshUiState(enrolled = keys.size)
    }
    fun dismissError() { ui.value = ui.value.copy(error = null) }
    internal fun current(id: Long) = requested && id == generation && enabled.value && !FieldPolicy.quiet.value && !WipeInProgress.isActive
    fun start() {
        if (requested) return
        if (keys.isEmpty() || !enabled.value || FieldPolicy.quiet.value || WipeInProgress.isActive) {
            ui.value = ui.value.copy(error = "Allow sharing, disable Network-Quiet and enroll an intended peer first."); return
        }
        requested = true
        val id = ++generation
        ui.value = MeshUiState(starting = true, enrolled = keys.size)
        try {
            context.startForegroundService(Intent(context, MeshService::class.java).putExtra("session", id))
            scope.launch(Dispatchers.Main) {
                delay(15_000)
                if (current(id) && !ui.value.isActive) fail(id, "BLE startup timed out")
            }
        } catch (_: Exception) { fail(id, "Foreground start denied. Retry while visible.") }
    }
    @SuppressLint("MissingPermission")
    internal fun attach(id: Long) {
        if (!current(id) || server != null) return
        val manager = context.getSystemService(BluetoothManager::class.java)
        val scanner = manager?.adapter?.bluetoothLeScanner
        if (scanner == null) { fail(id, "BLE scanner unavailable"); return }
        val valid = { current(id) }
        val failure = { message: String -> fail(id, message) }
        try {
            discovery = MeshDiscovery(context, scanner, keys.values.toList(), valid, ::receive, failure)
            discovery!!.start()
            ui.value = ui.value.copy(scanning = true)
            server = MeshBleServer(context, manager, valid, ::answer, { advertised ->
                ui.value = ui.value.copy(gattReady = true, advertising = advertised,
                    isActive = advertised && ui.value.scanning, starting = !advertised)
            }, { ui.value = ui.value.copy(sent = ui.value.sent + 1) }, failure)
            server!!.start()
        } catch (_: Exception) { fail(id, "Scanner or GATT start failed. Check Bluetooth and permissions."); return }
        maintenance = scope.launch(Dispatchers.Main) {
            try {
                while (current(id)) {
                    if (!manager.adapter.isEnabled) { fail(id, "Bluetooth turned off"); return@launch }
                    val next = withContext(Dispatchers.IO) {
                        val now = System.currentTimeMillis()
                        alerts.getActiveAlerts().mapNotNull { CooperativeObservation.fromAlert(it, now) }.distinctBy { it.id }.take(12)
                    }
                    if (!current(id)) break
                    samples = next
                    publish()
                    delay(5_000)
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { fail(id, "Peer updates unavailable") }
        }
    }
    private fun answer(bytes: ByteArray): Pair<ByteArray, Boolean>? {
        if (!ui.value.isActive) return null
        for (key in keys.values) {
            val poll = key.open(bytes, null) ?: continue
            val now = System.currentTimeMillis()
            val fresh = samples.filter { it.timestamp in (now - 120_000)..now }
            if (fresh.isEmpty()) return key.seal(MeshProtocol.HEARTBEAT, poll.request) to false
            val index = (cursor[poll.sender] ?: 0) % fresh.size
            cursor[poll.sender] = index + 1
            return key.seal(MeshProtocol.OBSERVATION, poll.request, fresh[index].encode()) to true
        }
        return null
    }
    private fun receive(message: PeerChannel.Message, rssi: Int): Boolean {
        if (!ui.value.isActive) return false
        val now = System.currentTimeMillis()
        if (message.type == MeshProtocol.OBSERVATION) {
            val sample = CooperativeObservation.decode(message.body, message.sender, now) ?: return false
            if (aggregator.receive(sample)) {
                localization.receive(sample)
                ui.value = ui.value.copy(totalAlertsReceived = ui.value.totalAlertsReceived + 1)
            }
        }
        peers[message.sender] = MeshViewModel.PeerInfo(message.sender, rssi, now)
        publish()
        return true
    }
    private fun publish() {
        val now = System.currentTimeMillis()
        peers.entries.removeAll { now - it.value.lastSeen !in 0..120_000L }
        val fixes = localization.snapshot(now)
        val (recent, groups) = aggregator.snapshot(now)
        val contributing = fixes.flatMap { it.observations }.distinctBy { it.deviceId }.size
        val tracked = fixes.map { t -> TrackedCid(t.identity.key, t.cellId, t.observations.size, t.participatingDevices,
            t.hasEstimate, t.estimatedLat, t.estimatedLng, t.accuracyLabel) }
        ui.value = ui.value.copy(nearby = discovery?.prune() ?: 0, connectedPeerCount = peers.size,
            discoveredPeers = peers.values.toList(), recentMeshAlerts = recent,
            correlatedAlerts = groups, corroboratedAlertCount = groups.count { it.isCorroborated },
            cooperativeMode = CooperativeModeState(ui.value.isActive, peers.size, samples.size, contributing, tracked, fixes))
    }
    internal fun fail(id: Long, reason: String) { if (generation == id) shutdown(reason) }
    internal fun detached(id: Long) { if (generation == id) shutdown(null) }
    fun stop() {
        if (Looper.myLooper() == Looper.getMainLooper()) shutdown(null) else {
            generation++
            scope.launch(Dispatchers.Main) { shutdown(null) }
        }
    }
    private fun shutdown(error: String?) {
        generation++; requested = false
        maintenance?.cancel(); maintenance = null
        discovery?.stop(); discovery = null
        server?.stop(); server = null
        peers.clear(); samples = emptyList(); cursor.clear()
        keys.values.forEach { it.clear() }; keys.clear()
        aggregator.clear(); localization.clear()
        ui.value = MeshUiState(error = error)
        context.stopService(Intent(context, MeshService::class.java))
    }
}

/** Do not access the location provider outside a current, active, opted-in session. */
internal fun MeshUiState.receiverFix(current: Boolean, now: Long, read: () -> ReceiverFix?): ReceiverFix? {
    if (!current || !isActive) return null
    return read()?.takeIf { it.usableAt(now) && (it.latitude != 0.0 || it.longitude != 0.0) }
}
