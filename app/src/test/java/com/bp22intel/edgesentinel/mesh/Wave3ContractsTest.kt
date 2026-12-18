package com.bp22intel.edgesentinel.mesh

import com.bp22intel.edgesentinel.domain.model.*
import com.bp22intel.edgesentinel.service.StatusSnapshot
import com.bp22intel.edgesentinel.ui.map.radarVector
import org.junit.Assert.*
import org.junit.Test

class Wave3ContractsTest {
    private val now = 1_000_000L
    private val secret = MeshProtocol.invite()
    private val local = PeerChannel(secret, true)
    private val remote = PeerChannel(secret, false)
    private val id = TowerIdentity("NR", 310, 260, 41, 5_000_000_000L)
    private val sample = CooperativeObservation("abc", now, 0.0, 29.125, id, -98,
        ThreatType.SIGNAL_ANOMALY, ThreatLevel.THREAT)

    @Test fun peerPollRequiresCorrectKeyDirectionAgeAndMac() {
        val poll = local.seal(MeshProtocol.POLL, 41, now = now)
        assertNull(local.open(poll, null, now))
        assertNull(PeerChannel(MeshProtocol.invite(), false).open(poll, null, now))
        assertNull(remote.open(poll, null, now + 30_001))
        assertNull(remote.open(poll, null, now - 5_001))
        for (i in poll.indices) {
            val bad = poll.copyOf(); bad[i] = (bad[i].toInt() xor 1).toByte()
            assertNull(remote.open(bad, null, now))
        }
        assertEquals(41L, remote.open(poll, null, now)?.request)
        assertNull(remote.open(poll, null, now))
    }
    @Test fun repliesAreBoundToRequestAndRetiredOnStop() {
        val frame = remote.seal(MeshProtocol.OBSERVATION, 9, sample.encode(), now)
        assertNull(local.open(frame, 8, now))
        assertNull(local.open(frame, null, now))
        assertArrayEquals(sample.encode(), local.open(frame, 9, now)?.body)
        assertNull(local.open(frame, 9, now))
        local.clear()
        assertNull(local.open(remote.seal(MeshProtocol.HEARTBEAT, 10, now = now), 10, now))
    }
    @Test fun boundedWindowAllowsReorderingOnce() {
        val window = ReplayWindow()
        assertFalse(window.accept(0)); assertTrue(window.accept(65)); assertTrue(window.accept(2))
        assertFalse(window.accept(1)); assertFalse(window.accept(2)); assertTrue(window.accept(1000))
        assertFalse(window.accept(65))
    }
    @Test fun boundedFramesAndFullNci() {
        val bytes = sample.encode()
        assertEquals(sample, CooperativeObservation.decode(bytes, "abc", now))
        assertNull(CooperativeObservation.decode(bytes, "abc", now + 120_001))
        assertNull(CooperativeObservation.decode(bytes, "abc", now - 5_001))
        assertNull(CooperativeObservation.decode(bytes + 0, "abc", now))
        assertNull(CooperativeObservation.decode(sample.copy(latCoarse = 91.0).encode(), "abc", now))
        assertNull(CooperativeObservation.decode(sample.copy(rsrp = -161).encode(), "abc", now))
        assertNull(remote.open(ByteArray(177), 0, now))
        assertTrue(runCatching { local.seal(MeshProtocol.OBSERVATION, 0, ByteArray(83)) }.isFailure)
    }
    @Test fun consensusIsPerOperatorAndPeerAndExpires() {
        val agg = MeshAlertAggregator()
        assertTrue(agg.receive(sample)); assertFalse(agg.receive(sample))
        agg.receive(sample.copy(timestamp = now - 1))
        agg.receive(sample.copy(deviceId = "def", identity = id.copy(mnc = 1)))
        assertFalse(agg.snapshot(now).second.any { it.isCorroborated })
        agg.receive(sample.copy(deviceId = "def"))
        assertEquals(1, agg.snapshot(now).second.count { it.isCorroborated })
        assertTrue(agg.snapshot(now + 120_001).first.isEmpty())
    }
    @Test fun radarScalesAndWrapsLongitude() {
        assertEquals(333.58, radarVector(60.0 to 0.0, 60.0 to 0.006).first, 0.1)
        assertEquals(222.39, radarVector(0.0 to 179.999, 0.0 to -179.999).first, 0.1)
    }
    @Test fun snapshotRejectsMissingFutureAndExpiredData() {
        assertFalse(StatusSnapshot().fresh(now))
        val s = StatusSnapshot(updatedAtMs = now)
        assertFalse(s.fresh(now - 1)); assertFalse(s.fresh(now + 660_001)); assertTrue(s.fresh(now))
    }
}
