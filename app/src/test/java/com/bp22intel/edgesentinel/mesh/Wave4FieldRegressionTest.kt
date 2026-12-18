package com.bp22intel.edgesentinel.mesh

import android.content.ContextWrapper
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.preferencesOf
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.GenerationTowerFake
import com.bp22intel.edgesentinel.allocateWithoutConstructor
import com.bp22intel.edgesentinel.data.local.dao.AlertDao
import com.bp22intel.edgesentinel.data.local.dao.EstimatedTowerPositionDao
import com.bp22intel.edgesentinel.detection.geo.ThreatGeolocation
import com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker
import com.bp22intel.edgesentinel.detection.network.*
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.fusion.ActiveDetection
import com.bp22intel.edgesentinel.fusion.SensorFusionEngine
import com.bp22intel.edgesentinel.fusion.ThreatNarrator
import com.bp22intel.edgesentinel.sensor.MotionDetector
import com.bp22intel.edgesentinel.sensor.ReceiverFix
import com.bp22intel.edgesentinel.service.DiagnosticTimeline
import com.bp22intel.edgesentinel.service.LiveStatus
import com.bp22intel.edgesentinel.service.StatusSnapshot
import com.bp22intel.edgesentinel.ui.sweep.SweepModeViewModel
import com.bp22intel.edgesentinel.ui.sweep.SweepUiState
import com.bp22intel.edgesentinel.widget.widgetText
import java.lang.reflect.Proxy
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.*
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class Wave4FieldRegressionTest {
    private class NoServices : ContextWrapper(null) {
        override fun getSystemService(name: String): Any = error("Unexpected platform access: $name")
    }
    private val context = allocateWithoutConstructor(NoServices::class.java)
    private inline fun <reified T> unused(): T = Proxy.newProxyInstance(
        T::class.java.classLoader, arrayOf(T::class.java)
    ) { _, method, _ -> error("Unexpected ${method.name}") } as T

    @Test fun quietModeBlocksAllProbeEntryPointsBeforeNetworkLookup() = runTest {
        val original = NetworkProbePolicy.networkQuietMode
        try {
            NetworkProbePolicy.networkQuietMode = true
            // No Android connectivity service exists in this test. Even a lookup would throw.
            assertNull(NetworkProbePolicy.capture(context))
            val tls = TlsIntegrityChecker(context)
            val dns = DnsIntegrityChecker(context)
            val portal = CaptivePortalDetector(context).runCheck()
            val snapshot = NetworkIntegritySnapshot(dnsIntegrity = dns.runFullCheck(),
                tlsIntegrity = tls.runFullCheck(), captivePortal = portal)
            for (status in listOf(snapshot.status, snapshot.dnsIntegrity!!.status, snapshot.tlsIntegrity!!.status,
                portal.status, tls.checkEndpoint(TlsIntegrityChecker.PROBE_ENDPOINTS.first()).status,
                dns.checkDomain("test.invalid").status)) {
                assertEquals(ProbeStatus.DISABLED_BY_OPSEC, status)
            }
            assertFalse(snapshot.hasCoverage)
            assertFalse(snapshot.isClean)
            assertEquals(0, snapshot.trustScore)
        } finally { NetworkProbePolicy.networkQuietMode = original }
    }

    @Test fun missingRouteMakesEachActualCheckerInconclusiveNotClean() = runTest {
        val original = NetworkProbePolicy.networkQuietMode
        try {
            NetworkProbePolicy.networkQuietMode = false
            val tls = TlsIntegrityChecker(context).runFullCheck(null)
            val dns = DnsIntegrityChecker(context).runFullCheck(null)
            val portal = CaptivePortalDetector(context).runCheck(null)
            assertFalse(tls.overallClean)
            assertFalse(dns.overallClean)
            val snapshot = NetworkIntegritySnapshot(dnsIntegrity = dns, tlsIntegrity = tls, captivePortal = portal,
                trustScore = 100)
            for (status in listOf(tls.status, dns.status, portal.status, snapshot.status)) {
                assertEquals(ProbeStatus.INCONCLUSIVE, status)
            }
            assertFalse(snapshot.isClean)
            assertTrue(snapshot.trustScore < 100)
            assertEquals(ProbeStatus.INCONCLUSIVE, CaptivePortalResult(captivePortalDetected = false,
                httpStatusCode = 503).status)
        } finally { NetworkProbePolicy.networkQuietMode = original }
    }

    @Test fun independentHmacCoversBothHeaderAndEncryptedBody() {
        fun sign(key: ByteArray, bytes: ByteArray) = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(bytes)
        }
        val invite = MeshProtocol.invite()
        val sender = PeerChannel(invite, true)
        val receiver = PeerChannel(invite, false)
        val body = byteArrayOf(1, 2, 3, 4)
        val frame = sender.seal(MeshProtocol.OBSERVATION, 71L, body, 100_000L)
        val key = sign(invite.toByteArray(Charsets.US_ASCII), "edge-mesh/v3/true/auth".toByteArray())
        val signed = frame.copyOf(frame.size - 32)
        assertArrayEquals(sign(key, signed), frame.copyOfRange(signed.size, frame.size))
        val bad = frame.copyOf().apply { this[46] = (this[46].toInt() xor 1).toByte() }
        assertNull(receiver.open(bad, 71L, 100_000L))
        assertArrayEquals(body, receiver.open(frame, 71L, 100_000L)?.body)
        assertNull(receiver.open(frame, 71L, 100_000L))
    }

    @Test fun meshAndSweepShareControllerStateAndNeverFabricateLocation() = runTest {
        Dispatchers.setMain(UnconfinedTestDispatcher(testScheduler))
        try {
            val settings = object : DataStore<Preferences> {
                override val data = flowOf(preferencesOf(booleanPreferencesKey("cooperative_localization_enabled") to true))
                override suspend fun updateData(transform: suspend (Preferences) -> Preferences): Preferences =
                    error("Unexpected settings write")
            }
            val known = GenerationTowerFake()
            val tracker = TowerPositionTracker(context, unused<EstimatedTowerPositionDao>(), known,
                allocateWithoutConstructor(MotionDetector::class.java))
            val geo = ThreatGeolocation(known, tracker)
            val session = MeshSessionController(context, unused<AlertRepository>(), geo, settings, backgroundScope)
            val mesh = MeshViewModel(session)
            val sweep = SweepModeViewModel(context, session, geo)
            try {
                runCurrent()
                assertSame(mesh.session, sweep.session)
                assertSame(mesh.uiState, sweep.session.uiState)
                assertTrue(mesh.isCooperativeEnabled.value)
                mesh.startMesh() // No enrollment: both clients must see the same failure, not a phantom session.
                assertNotNull(sweep.session.uiState.value.error)
                assertNull(session.location())
                assertNull(sweep.uiState.value.receiver)
                assertTrue(sweep.uiState.value.userLat.isNaN() && sweep.uiState.value.userLng.isNaN())
                val active = MeshUiState(isActive = true)
                val now = 80_000L
                val fix = ReceiverFix(30.25, -97.75, 12.0, now)
                assertNull(active.receiverFix(false, now) { error("Do not query after revocation") })
                assertNull(MeshUiState().receiverFix(true, now) { error("Do not query while inactive") })
                assertNull(active.receiverFix(true, now) { null })
                assertNull(active.receiverFix(true, now) { fix.copy(latitude = 0.0, longitude = 0.0) })
                assertNull(active.receiverFix(true, now + 30_001L) { fix })
                val state = SweepUiState(receiver = active.receiverFix(true, now) { fix })
                assertSame(fix, state.receiver)
                assertEquals(fix.latitude, state.userLat, 0.0)
                assertEquals(fix.longitude, state.userLng, 0.0)
            } finally {
                sweep.viewModelScope.cancel()
                mesh.viewModelScope.cancel()
            }
        } finally {
            // Retire the controller's collectors before restoring Android's main dispatcher.
            backgroundScope.coroutineContext.job.cancelAndJoin()
            Dispatchers.resetMain()
        }
    }

    @Test fun widgetUsesActualInactiveUnknownAndFusedThreatStateAndRejectsStaleData() = runTest {
        val fusion = SensorFusionEngine(ThreatNarrator())
        val live = LiveStatus(context, unused<AlertDao>(), fusion, backgroundScope, DiagnosticTimeline())
        try {
            live.running(false)
            val off = live.status.value.widgetText(System.currentTimeMillis())
            assertEquals("INACTIVE", off.label)
            assertTrue(off.detail.startsWith("Inactive | 0 open"))
            live.running(true)
            val starting = live.status.value.widgetText(System.currentTimeMillis())
            assertEquals("UNKNOWN", starting.label)
            assertTrue(starting.detail.startsWith("Starting checks"))
            fusion.ingestDetection(ActiveDetection(SensorCategory.CELLULAR, "FAKE_BTS", "test", 0.95,
                System.currentTimeMillis()))
            live.running(true)
            val threat = live.status.value.copy(activeAlertCount = 3)
            assertEquals("THREAT", threat.widgetText(threat.updatedAtMs).label)
            assertTrue("3 open" in threat.widgetText(threat.updatedAtMs).detail)
            assertEquals("UNKNOWN", threat.widgetText(threat.updatedAtMs + 660_001L).label)
            assertEquals("No current scan", StatusSnapshot().widgetText(System.currentTimeMillis()).detail)
        } finally { fusion.clearAll() }
    }
}
