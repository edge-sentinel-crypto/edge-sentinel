package com.bp22intel.edgesentinel.detection

import com.bp22intel.edgesentinel.GenerationTowerFake
import com.bp22intel.edgesentinel.InMemorySightingDao
import com.bp22intel.edgesentinel.allocateWithoutConstructor
import com.bp22intel.edgesentinel.baseline.BaselineManager
import com.bp22intel.edgesentinel.calibration.fitPathLoss
import com.bp22intel.edgesentinel.cell
import com.bp22intel.edgesentinel.data.local.dao.TrustedNetworkDao
import com.bp22intel.edgesentinel.data.local.entity.BleDeviceEntity
import com.bp22intel.edgesentinel.detection.bluetooth.BleAlertManager
import com.bp22intel.edgesentinel.detection.detectors.*
import com.bp22intel.edgesentinel.detection.engine.ThreatDetectionEngine
import com.bp22intel.edgesentinel.detection.geo.NonlinearLeastSquares
import com.bp22intel.edgesentinel.detection.network.*
import com.bp22intel.edgesentinel.detection.scoring.ThreatScorer
import com.bp22intel.edgesentinel.detection.wifi.*
import com.bp22intel.edgesentinel.domain.model.*
import com.bp22intel.edgesentinel.fusion.*
import com.bp22intel.edgesentinel.sensor.*
import java.lang.reflect.Proxy
import kotlin.math.log10
import kotlin.math.roundToInt
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class Wave3DetectionTest {
    private val now = System.currentTimeMillis()
    private fun event(sensor: SensorCategory, kind: String, key: String = kind) =
        ActiveDetection(sensor, kind, kind, 0.8, now, 30.0, -97.0, key)

    @Test fun allTenNamedRulesMatchProducerVocabulary() {
        val engine = SensorFusionEngine(ThreatNarrator())
        fun cellular(id: Long, type: ThreatType, details: String = "{}") =
            Alert(id, now, type, ThreatLevel.THREAT, Confidence.HIGH, type.name, details, null).asFusionEvent()
        val snapshot = WifiScanSnapshot(emptyList(), now, receiverFix = ReceiverFix(30.0, -97.0, 10.0, now))
        fun wifi(type: WifiThreatType) = WifiDetectionResult(type, 3.0, Confidence.HIGH, type.name, emptyMap())
            .asFusionEvent(snapshot)
        val tracker = BleDeviceEntity(macAddress = "AA:BB:CC:DD:EE:FF", advertisingDataHash = "hash",
            manufacturerId = null, deviceName = null, firstSeen = now, lastSeen = now, locationClusters = "[]",
            seenCount = 2, isTrackerType = true, trackerProtocol = "Find My")
        val events = listOf(
            cellular(1, ThreatType.NETWORK_DOWNGRADE), wifi(WifiThreatType.EVIL_TWIN), vpnDropEvent(now),
            cellular(2, ThreatType.SILENT_SMS),
            cellular(3, ThreatType.FAKE_BTS,
                """{"unknown_cid_1":true,"receiverLatitude":30.0,"receiverLongitude":-97.0,"receiverAccuracyM":10}"""),
            cellular(4, ThreatType.KNOWN_TOWER_ANOMALY, """{"signal_anomaly_1":true}"""),
            wifi(WifiThreatType.ROGUE_AP), dnsHijackEvent("test.invalid", now), tlsMitmEvent("test.invalid", now),
            BleAlertManager.BleAlert(BleAlertManager.BleAlertType.KNOWN_TRACKER_DETECTED, tracker, 0.8f,
                "Tracker", emptyMap()).asFusionEvent(),
            cellular(5, ThreatType.TRACKING_PATTERN)
        )
        engine.ingestDetections(events.take(3))
        assertEquals(FusedThreatLevel.CRITICAL, engine.currentAssessment.value.overallLevel)
        assertEquals(events.take(3).map { it.eventId }.toSet(), engine.matchedEventIds.value["coordinated_attack"]!!.toSet())
        engine.ingestDetections(events + events)
        assertEquals(events.size, engine.currentAssessment.value.activeThreatCount)
        assertEquals(setOf("coordinated_attack", "imsi_catcher_targeted", "dual_rogue_infrastructure",
            "active_network_interception", "combined_surveillance", "cell_downgrade_solo", "evil_twin_solo",
            "vpn_drop_solo", "fake_bts_solo", "ble_tracker_solo"), engine.matchedEventIds.value.keys)
        engine.clearAll()
    }

    @Test fun noSpatialEvidenceOrSharedPrimaryCannotConfirmCompound() {
        val cell = event(SensorCategory.CELLULAR, "new_tower")
        val ap = event(SensorCategory.WIFI, "ROGUE_AP")
        val rule = FusionRuleSet.getAllRules().single { it.id == "dual_rogue_infrastructure" }
        assertFalse(rule.matches(listOf(cell.copy(latitude = null), ap.copy(latitude = null))))
        assertFalse(rule.matches(listOf(cell, ap.copy(lineageId = cell.lineageId))))
        assertFalse(rule.matches(listOf(cell, ap.copy(primary = false))))
        assertFalse(rule.matches(listOf(cell, ap.copy(timestamp = now - 300_001))))
        assertTrue(rule.matches(listOf(cell, ap)))
    }

    @Test fun scopedDismissalAndQuietExpiry() {
        var elapsed = 1000L
        val engine = SensorFusionEngine(ThreatNarrator()).apply { wallTime = { now }; this.elapsed = { elapsed } }
        val a = event(SensorCategory.WIFI, "EVIL_TWIN", "bssid:a")
        val b = event(SensorCategory.WIFI, "EVIL_TWIN", "bssid:b")
        val c = event(SensorCategory.CELLULAR, "FAKE_BTS")
        engine.ingestDetections(listOf(a, b, c))
        engine.dismissDetection(a.eventId)
        engine.ingestDetection(a)
        assertEquals(2, engine.currentAssessment.value.activeThreatCount)
        engine.dismissTarget("bssid:b")
        assertEquals(1, engine.currentAssessment.value.activeThreatCount)
        assertEquals(listOf(c.eventId), engine.matchedEventIds.value["fake_bts_solo"])
        elapsed += 299_999
        assertEquals(1, engine.currentAssessment.value.activeThreatCount)
        elapsed++
        assertEquals(FusedThreatLevel.CLEAR, engine.currentAssessment.value.overallLevel)
        assertTrue(engine.matchedEventIds.value.isEmpty())
        engine.clearAll()
    }

    @Test fun baselineDistanceIdenticalBoundaryAndAntipode() {
        val manager = allocateWithoutConstructor(BaselineManager::class.java)
        assertEquals(0.0, manager.haversineDistance(30.0, -97.0, 30.0, -97.0), 0.0)
        for (m in listOf(99.0, 101.0, Math.PI * 6_371_000)) {
            assertEquals(m, manager.haversineDistance(0.0, 0.0, 0.0, Math.toDegrees(m / 6_371_000)), 0.01)
        }
    }

    @Test fun simultaneousNeighborsAreNotTransitions() = runTest {
        val detector = NetworkDowngradeDetector()
        val neighbor = cell(100, NetworkType.NR)
        repeat(15) { assertNull(detector.analyze(listOf(cell(7, registered = true), neighbor), listOf(neighbor))) }
        val peers = (1..6).map { cell(it, NetworkType.NR, lastSeen = now) }
        assertTrue(NrAnomalyPatterns.detectBiddingDown(peers, peers).isEmpty())
        assertTrue(NrAnomalyPatterns.detectSuspiciousReselection(peers, emptyList()).isEmpty())
        assertTrue(NrAnomalyPatterns.detectNrDowngrade(emptyList(), peers).isEmpty())
    }

    @Test fun servingEdgesRespectSubscriptionAndOnlyReportDepartures() {
        val timeline = ServingTimeline()
        val downgrade = NetworkDowngradeDetector()
        val tracking = TrackingPatternDetector()
        val lte = cell(1, registered = true, lastSeen = now - 45_000)
        val gsm = cell(2, NetworkType.GSM, registered = true, lastSeen = now - 30_000)
        val a = ServingContext(1)
        val b = ServingContext(2)
        timeline.observe(listOf(lte), a, now)
        assertNull(downgrade.analyzeTransition(timeline.observe(listOf(gsm), b, now)))
        val frame = timeline.observe(listOf(gsm), a, now)
        assertEquals("LTE", downgrade.analyzeTransition(frame)!!.details["fromNetwork"])
        assertTrue(tracking.analyzeTransition(frame, emptyList())!!.details.containsKey("short_duration"))
        assertNull(timeline.observe(listOf(gsm), a, now))
        assertNull(downgrade.analyzeTransition(timeline.observe(listOf(gsm.copy(lastSeen = now)), a, now)))
        assertNull(timeline.observe(listOf(lte), a, now))
    }

    @Test fun radioSentinelsNeverBecomeEvidence() = runTest {
        val invalid = listOf(cell(1, signal = 0), cell(0), cell(1, signal = Int.MAX_VALUE),
            cell(Int.MAX_VALUE), cell(2).copy(cid = Long.MAX_VALUE))
        assertNull(FakeBtsDetector().analyze(invalid, listOf(cell(99))))
        val nr = invalid.map { it.copy(networkType = NetworkType.NR) }
        assertTrue(NrAnomalyPatterns.detectFakeGnodeb(nr, nr, listOf(cell(99))).isEmpty())
        assertTrue(NrAnomalyPatterns.detectSignalAnomalies(nr, emptyList()).isEmpty())
    }

    @Test fun duplicatePciScoredOnceAndNeverAcrossOperators() = runTest {
        val detector = BehavioralBaselineDetector(GenerationTowerFake())
        val cell = cell(555).copy(pci = 1)
        assertNull(detector.analyze(listOf(cell, cell.copy(mnc = 1, pci = 2)), emptyList()))
        assertEquals(5.0, detector.analyze(listOf(cell, cell.copy(pci = 2), cell.copy(pci = 2)), emptyList())!!.score, 0.0)
    }

    @Test fun protocolOrCipherCannotCorroborateItself() = runTest {
        for (kind in listOf(ThreatType.REGISTRATION_FAILURE, ThreatType.CIPHER_ANOMALY)) {
            val detector = object : ThreatDetector {
                override val type = kind
                override suspend fun analyze(cells: List<CellTower>, history: List<CellTower>) =
                    DetectionResult(kind, 8.0, Confidence.HIGH, "single", mapOf("cipherConfirmed" to "true", "observedFailure" to "true"))
            }
            val engine = ThreatDetectionEngine(setOf(detector), ThreatScorer(), allocateWithoutConstructor(BaselineManager::class.java))
            assertEquals(listOf(kind), engine.runScan(listOf(cell(1)), emptyList()).map { it.threatType })
        }
    }

    @Test fun offlineNetworkNeverHasPerfectTrust() {
        val tls = TlsCheckResult("test", certificateChainValid = false, mitmDetected = false, error = "offline")
        val dns = DnsCheckResult("test", deviceResult = DnsResolverResult("", "", emptyList(), 0),
            trustedResults = emptyList(), hijackDetected = false)
        assertEquals(ProbeStatus.INCONCLUSIVE, tls.status)
        assertEquals(ProbeStatus.INCONCLUSIVE, dns.status)
        val snapshot = NetworkIntegritySnapshot(dnsIntegrity = DnsIntegrityResult(domainResults = listOf(dns), overallClean = false),
            tlsIntegrity = TlsIntegrityResult(endpointResults = listOf(tls), overallClean = false),
            captivePortal = CaptivePortalResult(captivePortalDetected = false), trustScore = 100)
        assertFalse(snapshot.isClean)
        assertFalse(snapshot.hasCoverage)
        assertTrue(snapshot.trustScore < 100)
    }

    @Test fun portalPrefixIsBounded() {
        val data = ByteArray(50000) { 65 }.inputStream()
        assertEquals(8192, readPortalPrefix(data, Long.MAX_VALUE).length)
        assertEquals(50000 - 8192, data.available())
    }

    @Test fun illConditionedGeometryFailsClosed() {
        val a = doubleArrayOf(40.0, -74.0)
        val b = doubleArrayOf(40.001, -74.0)
        val r = doubleArrayOf(80.0, 80.0, 80.0)
        assertNull(NonlinearLeastSquares.solve(arrayOf(a, a, a), r))
        assertNull(NonlinearLeastSquares.solve(arrayOf(a, b, a), r))
        assertNull(NonlinearLeastSquares.solve(arrayOf(a, b, doubleArrayOf(40.002, -74.0)), r))
        assertNotNull(NonlinearLeastSquares.solve(arrayOf(a, b, doubleArrayOf(40.0, -73.999)), r))
    }

    @Test fun pathLossRequiresIndependentDistancesAndValidSignal() {
        assertNull(fitPathLoss(emptyList()))
        assertNull(fitPathLoss(List(12) { 80.0 to -90 }))
        val data = (1..20).map { val d = 50.0 * it; d to (-30 - 30 * log10(d)).roundToInt() }
        assertEquals(3.0, fitPathLoss(data)!!.exponent, 0.1)
    }

    @Test fun priorWifiSnapshotCannotContainCurrentScan() {
        val dao = Proxy.newProxyInstance(TrustedNetworkDao::class.java.classLoader,
            arrayOf(TrustedNetworkDao::class.java)) { _, _, _ -> error("unused") } as TrustedNetworkDao
        val detector = WifiThreatDetector(dao, InMemorySightingDao())
        val ap = ObservedAp("aa:bb:cc:dd:ee:ff", "test", -25, 2412, SecurityType.WPA2, "[RSN-PSK-CCMP][ESS]")
        val history = (1..4).map { WifiScanSnapshot(listOf(ap.copy(bssid = "old")), now - it * 1000) }
        val scan = WifiScanSnapshot(listOf(ap), now)
        assertTrue(detector.analyze(scan, history + scan).any { it.threatType == WifiThreatType.ROGUE_AP })
        assertFalse(detector.analyze(scan.copy(timestamp = now + 1), history + scan).any { it.threatType == WifiThreatType.ROGUE_AP })
        assertEquals(SecurityType.WPA2, SecurityType.fromCapabilities(ap.capabilities))
        assertEquals(SecurityType.WPA3, SecurityType.fromCapabilities("[RSN-SAE][ESS]"))
        assertEquals(SecurityType.UNKNOWN, SecurityType.fromCapabilities("[UNFAMILIAR][ESS]"))
        assertNotEquals(ap.trustKey, ap.copy(securityType = SecurityType.OPEN).trustKey)
    }

    @Test fun coverageExpiresWithoutFreshReceipts() {
        val coverage = SensorCoverageState(SensorSource.CELLULAR, Coverage.ACTIVE, receivedElapsedMs = 1000)
        assertEquals(Coverage.ACTIVE, coverage.at(1100, 200).state)
        assertEquals(Coverage.STALE, coverage.at(1300, 200).state)
    }
    @Test fun sameLineageReplayedWithDifferentDatabaseIdIsNotNew() {
        val engine = SensorFusionEngine(ThreatNarrator())
        val source = event(SensorCategory.CELLULAR, "REGISTRATION_FAILURE").copy(lineageId = "callback:32")
        engine.ingestDetections(listOf(source, source.copy(eventId = "restored")))
        assertEquals(1, engine.currentAssessment.value.activeThreatCount)
        engine.dismissDetection(source.eventId)
        engine.ingestDetection(source.copy(eventId = "third"))
        assertEquals(0, engine.currentAssessment.value.activeThreatCount)
        engine.clearAll()
    }

    @Test fun producerReplayResolvesActualRuleAndRejectsStaleLocation() {
        val engine = SensorFusionEngine(ThreatNarrator())
        val fromCellular = Alert(timestamp = now, threatType = ThreatType.NETWORK_DOWNGRADE,
            severity = ThreatLevel.THREAT, confidence = Confidence.HIGH, summary = "LTE to GSM",
            detailsJson = "{}", cellId = null).asFusionEvent()
        val fix = ReceiverFix(30.0, -97.0, 15.0, now)
        val snapshot = WifiScanSnapshot(emptyList(), now, receiverFix = fix)
        val fromWifi = WifiDetectionResult(WifiThreatType.EVIL_TWIN, 3.0, Confidence.HIGH, "Twin", emptyMap())
        engine.ingestDetections(listOf(fromCellular, fromWifi.asFusionEvent(snapshot), vpnDropEvent(now)))
        assertEquals(FusedThreatLevel.CRITICAL, engine.currentAssessment.value.overallLevel)
        assertTrue(engine.matchedEventIds.value.containsKey("coordinated_attack"))
        assertNull(fromWifi.asFusionEvent(snapshot.copy(receiverFix = fix.copy(timestamp = now - 30_001))).latitude)
        val uncertain = event(SensorCategory.WIFI, "ROGUE_AP").copy(receiverAccuracyM = 80.0)
        val nearby = event(SensorCategory.CELLULAR, "NEW_TOWER").copy(receiverAccuracyM = 80.0)
        assertFalse(FusionRuleSet.getAllRules().single { it.id == "dual_rogue_infrastructure" }.matches(listOf(uncertain, nearby)))
        engine.clearAll()
    }

    @Test fun missingAndStaleTelemetryNeverTouchBaselineDao() = runTest {
        val daoType = com.bp22intel.edgesentinel.data.local.dao.BaselineDao::class.java
        val dao = Proxy.newProxyInstance(daoType.classLoader, arrayOf(daoType)) { _, _, _ -> error("unexpected learning") }
        val manager = BaselineManager(requireNotNull(daoType.cast(dao)), com.bp22intel.edgesentinel.baseline.BaselineScorer(),
            com.bp22intel.edgesentinel.baseline.BaselineLearner())
        for (towers in listOf(emptyList(), listOf(cell(1, lastSeen = now - 70_000)), listOf(cell(2, signal = 0)))) {
            assertEquals("unavailable", manager.processObservation(30.0, -97.0, towers).details["status"])
        }
        assertEquals("unavailable", manager.processObservation(Double.NaN, 0.0, listOf(cell(2))).details["status"])
    }

    @Test fun interleavedSubscriptionsAndReplaysCannotMatureAnomalyBaseline() = runTest {
        val detector = BehavioralBaselineDetector(GenerationTowerFake())
        val input = cell(26, lastSeen = now - 9000)
        repeat(10) { assertNull(detector.analyzeForSubscription(listOf(input), 1)) }
        val changed = input.copy(lacTac = 99, lastSeen = now - 8000)
        assertNull(detector.analyzeForSubscription(listOf(changed), 1))
        repeat(6) { detector.analyzeForSubscription(listOf(input.copy(lastSeen = now - 7000 + it * 1000)), 1) }
        assertNull(detector.analyzeForSubscription(listOf(changed.copy(lacTac = 100, lastSeen = now)), 2))
        assertNotNull(detector.analyzeForSubscription(listOf(changed.copy(lacTac = 100, lastSeen = now)), 1))
    }

    @Test fun noBurstFromUnrecoveredDropAndNoShortIntervalAfterThirtySeconds() {
        val timeline = ServingTimeline()
        val context = ServingContext(4)
        val previous = cell(7, NetworkType.NR, registered = true, lastSeen = now - 50_000)
        val fallback = cell(8, NetworkType.LTE, registered = true, lastSeen = now - 19_000)
        timeline.observe(listOf(previous), context, now)
        val frame = timeline.observe(listOf(fallback), context, now)
        assertNull(TrackingPatternDetector().analyzeTransition(frame, emptyList())?.details?.get("short_duration"))
        val gsm = cell(9, NetworkType.GSM, registered = true, lastSeen = now)
        val result = NetworkDowngradeDetector().analyzeTransition(timeline.observe(listOf(gsm), context, now))!!
        assertFalse(result.details.containsKey("downgrade_frequency"))
        val nsa = ServingTimeline()
        nsa.observe(listOf(previous), context, now)
        assertNull(NetworkDowngradeDetector().analyzeTransition(nsa.observe(listOf(fallback), context.copy(nsa = true), now)))
    }

    @Test fun findMyRequiresTypeLengthAndPayload() {
        val data = ByteArray(27) { 4 }
        assertFalse(com.bp22intel.edgesentinel.detection.bluetooth.isFindMyFrame(data))
        data[0] = 0x12
        data[1] = 0x19
        assertTrue(com.bp22intel.edgesentinel.detection.bluetooth.isFindMyFrame(data))
        assertFalse(com.bp22intel.edgesentinel.detection.bluetooth.isFindMyFrame(data.copyOf(26)))
        data.fill(0, 2)
        assertFalse(com.bp22intel.edgesentinel.detection.bluetooth.isFindMyFrame(data))
    }

    @Test fun loginScriptDoesNotImplyInjectionAndQuietModeIsNotPass() {
        val result = CaptivePortalResult(captivePortalDetected = true, activeContent = true, httpStatusCode = 200)
        assertFalse(result.jsInjectionDetected)
        assertEquals(ProbeStatus.SUSPICIOUS, result.status)
        assertEquals(ProbeStatus.DISABLED_BY_OPSEC, aggregateStatus(listOf(ProbeStatus.PASS, ProbeStatus.DISABLED_BY_OPSEC)))
        assertEquals(ProbeStatus.INCONCLUSIVE, aggregateStatus(emptyList()))
    }

    private class NoTelephonyContext : android.content.ContextWrapper(null) {
        override fun getSystemService(name: String): Any? = null
    }

    @Test fun failedFlushRetriesExactBatchAndWipeClearsCaches() = runTest {
        val daoType = com.bp22intel.edgesentinel.data.local.dao.EstimatedTowerPositionDao::class.java
        val batches = mutableListOf<List<*>>()
        val dao = Proxy.newProxyInstance(daoType.classLoader, arrayOf(daoType)) { _, method, args ->
            check(method.name == "upsertAll")
            batches += args!![0] as List<*>
            if (batches.size == 1) error("disk full")
            Unit
        }
        val known = GenerationTowerFake()
        known.towers.add(com.bp22intel.edgesentinel.data.local.entity.KnownTowerEntity(
            mcc = 310, mnc = 260, lac = 1, cid = 99L, latitude = 30.001, longitude = -97.0, range = 200, radio = "LTE"))
        val tracker = com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker(
            allocateWithoutConstructor(NoTelephonyContext::class.java), requireNotNull(daoType.cast(dao)), known,
            allocateWithoutConstructor(MotionDetector::class.java))
        val radio = cell(99, lastSeen = now)
        val error = runCatching { tracker.processScanResults(listOf(radio), 30.0, -97.0, 10.0, now) }.exceptionOrNull()
        assertEquals("disk full", error?.message)
        tracker.flushToDisk()
        assertEquals(2, batches.size)
        assertEquals(batches[0], batches[1])
        tracker.processScanResults(listOf(radio), 30.0, -97.0, 10.0, now)
        assertEquals(1, tracker.heatMapPoints.value[99L]?.size)
        assertEquals(1, tracker.estimatedPositions.value.size)
        tracker.reset()
        assertTrue(tracker.heatMapPoints.value.isEmpty())
        assertTrue(tracker.estimatedPositions.value.isEmpty())
        tracker.flushToDisk()
        assertEquals(2, batches.size)
    }

    @Test fun realFakeTowerFacetsAreOneWitnessNotTwo() = runTest {
        val result = FakeBtsDetector().analyze(listOf(cell(3456, signal = -45)), listOf(cell(1111)))!!
        val alert = Alert(timestamp = now, threatType = result.threatType, severity = ThreatLevel.THREAT,
            confidence = result.confidence, summary = result.summary, detailsJson = "{}", cellId = null)
        val event = alert.projectCellularEvidence(0.9, result.details)
        assertTrue(event.facets.containsAll(listOf("SIGNAL_SPIKE", "NEW_TOWER")))
        val rule = FusionRuleSet.getAllRules().single { it.id == "imsi_catcher_targeted" }
        val silent = event(SensorCategory.CELLULAR, "SILENT_SMS")
        assertFalse(rule.matches(listOf(event, silent)))
        assertTrue(rule.matches(listOf(event, silent, event(SensorCategory.CELLULAR, "SIGNAL_SPIKE"))))
    }

    @Test fun partialNetworkFailureDoesNotEraseASuspiciousResultOrClaimFullCoverage() {
        val suspicious = TlsCheckResult("one", certificateChainValid = false, mitmDetected = true)
        val disconnected = TlsCheckResult("two", certificateChainValid = false, mitmDetected = false, error = "offline")
        val snapshot = NetworkIntegritySnapshot(
            tlsIntegrity = TlsIntegrityResult(endpointResults = listOf(suspicious, disconnected), overallClean = false),
            dnsIntegrity = DnsIntegrityResult(domainResults = emptyList(), overallClean = true, status = ProbeStatus.PASS),
            captivePortal = CaptivePortalResult(captivePortalDetected = false, httpStatusCode = 204))
        assertEquals(ProbeStatus.SUSPICIOUS, snapshot.status)
        assertFalse(snapshot.hasCoverage)
        assertFalse(snapshot.isClean)
    }
}
