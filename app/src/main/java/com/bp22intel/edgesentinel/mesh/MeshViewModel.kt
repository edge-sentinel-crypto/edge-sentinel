package com.bp22intel.edgesentinel.mesh

import androidx.lifecycle.ViewModel
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject

@HiltViewModel
class MeshViewModel @Inject constructor(val session: MeshSessionController) : ViewModel() {
    val uiState = session.uiState
    val isCooperativeEnabled = session.enabled
    fun startMesh() = session.start()
    fun stopMesh() = session.stop()
    fun dismissError() = session.dismissError()
    data class PeerInfo(val deviceAddress: String, val rssi: Int, val lastSeen: Long,
        val deviceName: String? = null, val isEdgeSentinel: Boolean = true)
}

/** Cooperative mode state for the UI. */
data class CooperativeModeState(
    val isActive: Boolean = false,
    val edgeSentinelPeerCount: Int = 0,
    val sharingObservationCount: Int = 0,
    val receivingFromPeerCount: Int = 0,
    val trackedCids: List<TrackedCid> = emptyList(),
    val trilaterations: List<CooperativeTrilateration> = emptyList()
)

/** A CID being cooperatively tracked. */
data class TrackedCid(
    val identity: String,
    val cid: Long,
    val observationCount: Int,
    val participatingDevices: Int,
    val hasEstimate: Boolean,
    val estimatedLat: Double?,
    val estimatedLng: Double?,
    val accuracyLabel: String
)

data class MeshUiState(
    val starting: Boolean = false,
    val scanning: Boolean = false,
    val gattReady: Boolean = false,
    val advertising: Boolean = false,
    val enrolled: Int = 0,
    val nearby: Int = 0,
    val sent: Int = 0,
    val isActive: Boolean = false,
    val connectedPeerCount: Int = 0,
    val totalAlertsReceived: Int = 0,
    val corroboratedAlertCount: Int = 0,
    val recentMeshAlerts: List<MeshAlert> = emptyList(),
    val correlatedAlerts: List<MeshAlertAggregator.CorrelatedAlert> = emptyList(),
    val discoveredPeers: List<MeshViewModel.PeerInfo> = emptyList(),
    val cooperativeMode: CooperativeModeState = CooperativeModeState(),
    val error: String? = null
)
