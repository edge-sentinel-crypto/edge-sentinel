package com.bp22intel.edgesentinel

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.dao.BssidSightingDao
import com.bp22intel.edgesentinel.data.local.dao.CountryTowerCount
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.data.local.dao.TrustedNetworkDao
import com.bp22intel.edgesentinel.data.local.entity.KnownTowerEntity
import com.bp22intel.edgesentinel.detection.tower.CountryManifestEntry
import com.bp22intel.edgesentinel.detection.tower.DownloadResult
import com.bp22intel.edgesentinel.detection.tower.ManifestParser
import com.bp22intel.edgesentinel.detection.tower.MirrorClient
import com.bp22intel.edgesentinel.detection.tower.MirrorDownloadResult
import com.bp22intel.edgesentinel.detection.tower.MirrorManifest
import com.bp22intel.edgesentinel.detection.tower.OpenCelliDApi
import com.bp22intel.edgesentinel.detection.tower.TowerDatabaseManager
import com.bp22intel.edgesentinel.detection.wifi.ObservedAp
import com.bp22intel.edgesentinel.detection.wifi.SecurityType
import com.bp22intel.edgesentinel.detection.wifi.WifiScanSnapshot
import com.bp22intel.edgesentinel.detection.wifi.WifiThreatDetector
import com.bp22intel.edgesentinel.domain.model.FusedThreatAssessment
import com.bp22intel.edgesentinel.domain.model.FusedThreatLevel
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.model.SensorCategoryScore
import com.bp22intel.edgesentinel.domain.model.ThreatTrend
import com.bp22intel.edgesentinel.domain.model.WifiThreatType
import com.bp22intel.edgesentinel.export.AlertExporter
import com.bp22intel.edgesentinel.fusion.ActiveDetection
import com.bp22intel.edgesentinel.fusion.OverallThreatDashboard
import com.bp22intel.edgesentinel.fusion.SensorFusionEngine
import com.bp22intel.edgesentinel.fusion.ThreatNarrator
import com.bp22intel.edgesentinel.ui.settings.CountryInstallStatus
import com.bp22intel.edgesentinel.ui.settings.TowerDatabaseViewModel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.lang.reflect.Proxy
import java.util.concurrent.ConcurrentHashMap

@OptIn(ExperimentalCoroutinesApi::class)
class SwarmHardeningRegressionTest {

    @After
    fun cleanUpWipeGate() {
        WipeInProgress.resetForTests()
    }

    // =========================================================================
    // DET-003: Evil Twin security-downgrade preservation on trusted SSIDs
    // =========================================================================

    private fun newWifiDetector(): WifiThreatDetector {
        val trustedDao = Proxy.newProxyInstance(
            TrustedNetworkDao::class.java.classLoader,
            arrayOf(TrustedNetworkDao::class.java)
        ) { _, _, _ -> throw UnsupportedOperationException("unused") } as TrustedNetworkDao
        val sightingDao = Proxy.newProxyInstance(
            BssidSightingDao::class.java.classLoader,
            arrayOf(BssidSightingDao::class.java)
        ) { _, _, _ -> throw UnsupportedOperationException("unused") } as BssidSightingDao
        return WifiThreatDetector(trustedDao, sightingDao)
    }

    private fun observedAp(
        bssid: String,
        ssid: String,
        sec: SecurityType,
        sig: Int = -65,
        freq: Int = 2437
    ) = ObservedAp(
        bssid = bssid,
        ssid = ssid,
        signalStrength = sig,
        frequency = freq,
        securityType = sec,
        capabilities = ""
    )

    @Test
    fun det003_evilTwinSecurityDowngradeOnTrustedSsidIsNotSuppressed() {
        val detector = newWifiDetector()
        val legitA = observedAp("aa:aa:aa:aa:aa:01", "CorpNet", SecurityType.WPA2)
        val legitB = observedAp("aa:aa:aa:aa:aa:02", "CorpNet", SecurityType.WPA2)
        val rogueOpen = observedAp("de:ad:be:ef:00:01", "CorpNet", SecurityType.OPEN, sig = -42)

        val history = listOf(
            WifiScanSnapshot(listOf(legitA, legitB)),
            WifiScanSnapshot(listOf(legitA, legitB))
        )
        val results = detector.analyze(
            current = WifiScanSnapshot(listOf(legitA, rogueOpen)),
            history = history,
            trustedSsids = setOf("CorpNet")
        )

        val evilTwins = results.filter { it.threatType == WifiThreatType.EVIL_TWIN }
        assertTrue("Security downgrade Evil Twin on trusted SSID must not be suppressed", evilTwins.isNotEmpty())
        assertTrue(
            "Details must flag security_mismatch or trusted_anomaly",
            evilTwins.first().details.containsKey("security_mismatch") ||
                evilTwins.first().details.containsKey("trusted_anomaly")
        )
    }

    @Test
    fun det003_allTrustedBssidsAreStillSuppressed() {
        val detector = newWifiDetector()
        val ap1 = observedAp("aa:aa:aa:aa:aa:01", "CorpNet", SecurityType.WPA2)
        val ap2 = observedAp("aa:aa:aa:aa:aa:02", "CorpNet", SecurityType.OPEN)

        val results = detector.analyze(
            current = WifiScanSnapshot(listOf(ap1, ap2)),
            history = emptyList(),
            trustedBssids = setOf("aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"),
            trustedSsids = setOf("CorpNet")
        )

        assertFalse(
            "Explicitly trusted BSSIDs must remain suppressed",
            results.any { it.threatType == WifiThreatType.EVIL_TWIN }
        )
    }

    // =========================================================================
    // DET-009: SensorFusionEngine baseline anomaly / diversityBoost bounds
    // =========================================================================

    @Test
    fun det009_baselineAnomalyWithZeroDetectionsHasNonNegativeConfidence() {
        val engine = SensorFusionEngine(ThreatNarrator())
        engine.updateBaselineAnomalyScore(0.85)

        val assessment = engine.currentAssessment.value
        assertEquals(FusedThreatLevel.ELEVATED, assessment.overallLevel)
        assertTrue(
            "Confidence must not be negative when sensorDiversity is 0, got ${assessment.confidence}",
            assessment.confidence in 0.0..1.0
        )
    }

    @Test
    fun det009_spatialAndNonSpatialRuleEvaluationCompletesWithBoundedConfidence() {
        val engine = SensorFusionEngine(ThreatNarrator())
        val now = System.currentTimeMillis()
        engine.ingestDetections(
            listOf(
                ActiveDetection(
                    sensorCategory = SensorCategory.CELLULAR,
                    detectionType = "FAKE_BTS",
                    description = "Suspected fake base station",
                    score = 0.85,
                    timestamp = now,
                    latitude = 37.7749,
                    longitude = -122.4194
                ),
                ActiveDetection(
                    sensorCategory = SensorCategory.WIFI,
                    detectionType = "EVIL_TWIN",
                    description = "Evil twin AP",
                    score = 0.80,
                    timestamp = now,
                    latitude = 37.7749,
                    longitude = -122.4194
                )
            )
        )

        val assessment = engine.currentAssessment.value
        assertTrue(assessment.overallLevel.ordinal_rank >= FusedThreatLevel.ELEVATED.ordinal_rank)
        assertTrue(assessment.confidence in 0.0..1.0)
        assertEquals(2, assessment.activeThreatCount)
    }

    // =========================================================================
    // DET-013: OverallThreatDashboard honors higher rule-matched overallLevel
    // =========================================================================

    @Test
    fun det013_dashboardHonorsHigherFusionOverallLevelOverLowScore() {
        val narrator = ThreatNarrator()
        val engine = SensorFusionEngine(narrator)
        val dashboard = OverallThreatDashboard(engine, narrator)

        val lowScoreCriticalAssessment = FusedThreatAssessment(
            overallLevel = FusedThreatLevel.CRITICAL,
            contributingSignals = emptyList(),
            confidence = 0.9,
            narrative = "Rule matched critical threat",
            timestamp = System.currentTimeMillis(),
            trend = ThreatTrend.WORSENING,
            categoryScores = listOf(
                SensorCategoryScore(SensorCategory.CELLULAR, 0.2, 1, "FAKE_BTS")
            ),
            activeThreatCount = 1,
            timeSinceLastSignificantDetection = 1000L
        )

        val posture = dashboard.computePosture(lowScoreCriticalAssessment)
        assertEquals(FusedThreatLevel.CRITICAL, posture.level)
        assertEquals(FusedThreatLevel.CRITICAL.label, posture.levelLabel)
        assertTrue(posture.score < 2.0)
    }

    // =========================================================================
    // SEC-05: AlertExporter CSV formula-injection neutralization
    // =========================================================================

    @Test
    fun sec05_csvExportNeutralizesFormulaInjectionPrefixes() {
        val exporter = AlertExporter(ContextWrapper(null))
        val header = exporter.generateCsv(emptyList()).trim()
        assertEquals("alertId,timestamp,type,severity,confidence,summary,cellId,lac,mcc,mnc,signal", header)

        val escapeMethod = AlertExporter::class.java.getDeclaredMethod("csvEscape", String::class.java)
        escapeMethod.isAccessible = true
        fun escape(input: String): String = escapeMethod.invoke(exporter, input) as String

        assertEquals("'=CMD|' /C calc'!A0", escape("=CMD|' /C calc'!A0"))
        assertEquals("'+1+1", escape("+1+1"))
        assertEquals("\"'-2+3,comma\"", escape("-2+3,comma"))
        assertEquals("'@SUM(A1:A2)", escape("@SUM(A1:A2)"))
        assertEquals("'\tleadingTab", escape("\tleadingTab"))
        assertEquals("\"'\rleadingCr\"", escape("\rleadingCr"))
        assertEquals("Normal summary text", escape("Normal summary text"))
        assertEquals("\"Quoted \"\"value\"\", safe\"", escape("Quoted \"value\", safe"))
    }

    // =========================================================================
    // SEC-09: WipeInProgress.abort() preserves in-flight counter balance
    // =========================================================================

    @Test
    fun sec09_wipeAbortDoesNotDriveActiveOperationsNegative() = runBlocking {
        WipeInProgress.resetForTests()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()

        val job = async(Dispatchers.Default) {
            WipeInProgress.access {
                entered.complete(Unit)
                release.await()
                "done"
            }
        }

        entered.await()
        assertEquals(1, WipeInProgress.activeOperations)

        WipeInProgress.begin()
        assertTrue(WipeInProgress.isActive)
        WipeInProgress.abort()
        assertFalse(WipeInProgress.isActive)
        assertEquals(1, WipeInProgress.activeOperations)

        release.complete(Unit)
        assertEquals("done", job.await())
        assertEquals(0, WipeInProgress.activeOperations)
    }

    // =========================================================================
    // DB-001: Stale tower deletion removes only older rows for target MCCs
    // =========================================================================

    @Test
    fun db001_deleteStaleTowersRemovesOnlyOlderRowsForTargetMccs() = runBlocking {
        val dao = RegressionFakeKnownTowerDao()
        val context = RegressionFakeContext()
        val manager = TowerDatabaseManager(context, dao)

        dao.insertTowers(
            listOf(
                KnownTowerEntity(
                    mcc = 234, mnc = 15, lac = 10, cid = 100,
                    latitude = 51.5, longitude = -0.1, range = 1000,
                    radio = "LTE", source = "test", updated = 1000L, samples = 5
                ),
                KnownTowerEntity(
                    mcc = 310, mnc = 260, lac = 20, cid = 200,
                    latitude = 40.7, longitude = -74.0, range = 1000,
                    radio = "LTE", source = "test", updated = 1000L, samples = 5
                )
            )
        )

        val freshCsv = "radio,mcc,mnc,lac,cid,lon,lat,range,samples\nLTE,234,15,10,101,-0.12,51.51,800,12\n"
        val imported = manager.importFromCsv(
            inputStream = ByteArrayInputStream(freshCsv.toByteArray()),
            filterMcc = 234,
            importTimestamp = 2000L
        )
        assertEquals(1, imported)

        val deleted = manager.deleteStaleTowers(listOf(234), 2000L)
        assertEquals(1, deleted)
        assertNull("Stale MCC 234 tower must be removed", dao.findTower(234, 15, 10, 100))
        assertNotNull("Fresh MCC 234 tower must remain", dao.findTower(234, 15, 10, 101))
        assertNotNull("Untargeted MCC 310 tower must remain", dao.findTower(310, 260, 20, 200))
    }

    // =========================================================================
    // DB-002: Multi-MCC partial install status and OpenCelliD fallback guard
    // =========================================================================

    @Test
    fun db002_computeCountryStatusFlagsPartialInstallWhenMccsOrDateIncomplete() {
        assertEquals(
            CountryInstallStatus.PARTIAL,
            TowerDatabaseViewModel.computeCountryStatus(
                isInstalled = true,
                installedDate = "2026-10-17",
                manifestDataDate = "2026-10-17",
                allMccsInstalled = false,
                isBase = false
            )
        )
        assertEquals(
            CountryInstallStatus.PARTIAL,
            TowerDatabaseViewModel.computeCountryStatus(
                isInstalled = true,
                installedDate = null,
                manifestDataDate = "2026-10-17",
                allMccsInstalled = true,
                isBase = false
            )
        )
    }

    @Test
    fun db002_partialOpenCelliDFallbackReturnsFailureAndDoesNotSetInstalledDate() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val dao = RegressionFakeKnownTowerDao()
            val context = RegressionFakeContext()
            context.getSharedPreferences("edge_sentinel", Context.MODE_PRIVATE)
                .edit().putString("opencellid_token", "test-token").commit()

            val manager = TowerDatabaseManager(context, dao, dispatcher)
            val failingMirror = object : MirrorClient {
                override suspend fun getManifest(forceRefresh: Boolean): Result<MirrorManifest> =
                    Result.failure(Exception("offline"))

                override suspend fun downloadCountry(entry: CountryManifestEntry, cacheDir: File): MirrorDownloadResult =
                    MirrorDownloadResult.Failure("Mirror unavailable", isSha256Mismatch = false)
            }
            val partialApi = object : OpenCelliDApi {
                override suspend fun download(mcc: Int, token: String): DownloadResult {
                    return if (mcc == 234) {
                        val csv = "radio,mcc,mnc,lac,cid,lon,lat,range,samples\nLTE,234,15,10,101,-0.12,51.51,800,12\n"
                        DownloadResult.Success(ByteArrayInputStream(csv.toByteArray()))
                    } else {
                        DownloadResult.Failure("HTTP 500 for MCC $mcc", isRateLimit = false)
                    }
                }
            }

            val vm = TowerDatabaseViewModel(
                towerDatabaseManager = manager,
                context = context,
                mirrorClient = failingMirror,
                openCelliDApi = partialApi,
                ioDispatcher = dispatcher
            )

            val entry = CountryManifestEntry(
                iso2 = "GB",
                name = "United Kingdom",
                mccs = listOf(234, 235),
                file = "gb.csv.gz",
                rows = 10,
                bytes = 1024L,
                sha256 = "abc",
                dataDate = "2026-10-17"
            )

            val result = vm.downloadAndImportCountry(entry)
            assertTrue("Partial multi-MCC install must return failure", result.isFailure)
            assertTrue(
                "Failure message should report partial install",
                result.exceptionOrNull()?.message?.contains("Partial install", ignoreCase = true) == true
            )
            assertNull("Installed date must not be stamped on partial install", manager.getInstalledDate("GB"))
        } finally {
            Dispatchers.resetMain()
        }
    }

    // =========================================================================
    // DB-003: importFromCsv propagates DAO exceptions outside per-line catch
    // =========================================================================

    @Test
    fun db003_importFromCsvPropagatesBatchInsertExceptionImmediately() = runBlocking {
        val failingDao = RegressionFakeKnownTowerDao(throwOnInsert = IllegalStateException("SQLITE_FULL"))
        val manager = TowerDatabaseManager(RegressionFakeContext(), failingDao)

        val csv = buildString {
            appendLine("radio,mcc,mnc,lac,cid,lon,lat,range,samples")
            for (i in 1..5005) {
                appendLine("LTE,310,260,1001,$i,-73.985,40.748,1000,25")
            }
        }

        try {
            manager.importFromCsv(ByteArrayInputStream(csv.toByteArray()))
            fail("Expected IllegalStateException(SQLITE_FULL) to propagate")
        } catch (e: IllegalStateException) {
            assertEquals("SQLITE_FULL", e.message)
        }
        assertEquals("Batch insert should fail on first flush without retrying", 1, failingDao.insertCalls)
    }

    // =========================================================================
    // DB-008: Slim CSV auto-detection with integer longitude
    // =========================================================================

    @Test
    fun db008_slimCsvWithIntegerLongitudeParsesCoordinatesCorrectly() = runBlocking {
        val dao = RegressionFakeKnownTowerDao()
        val manager = TowerDatabaseManager(RegressionFakeContext(), dao)

        val headerlessSlimCsv = "LTE,310,260,1001,5001,-74,40.748,1000,25\n"
        val count = manager.importFromCsv(ByteArrayInputStream(headerlessSlimCsv.toByteArray()))

        assertEquals(1, count)
        val tower = dao.findTower(310, 260, 1001, 5001)
        assertNotNull(tower)
        assertEquals(-74.0, tower!!.longitude, 0.0001)
        assertEquals(40.748, tower.latitude, 0.0001)
        assertEquals(1000, tower.range)
        assertEquals(25, tower.samples)
    }

    // =========================================================================
    // DB-013: ManifestParser guards against malformed/truncated JSON
    // =========================================================================

    @Test
    fun db013_manifestParserRejectsMalformedJsonWithoutOobOrHang() {
        val malformedInputs = listOf(
            "{\"source\":\"\\u12\"}",
            "{\"source\":\"\\uZZZZ\"}",
            "{\"source\":\"unterminated",
            "{\"countries\":[{",
            "{\"schema\":",
            "not-an-object"
        )

        for (bad in malformedInputs) {
            try {
                ManifestParser.parse(bad)
                fail("Expected IllegalArgumentException for malformed JSON: $bad")
            } catch (_: IllegalArgumentException) {
                // Expected
            }
        }

        val valid = """
            {
              "schema": 1,
              "generated": "2026-10-17T00:00:00Z",
              "source": "OpenCelliD",
              "license_url": "https://creativecommons.org/licenses/by-sa/4.0/",
              "base_url": "https://example.com/towers/",
              "countries": [
                {
                  "iso2": "GB",
                  "name": "United Kingdom",
                  "mccs": [234, 235],
                  "file": "gb.csv.gz",
                  "rows": 1200,
                  "bytes": 4096,
                  "sha256": "deadbeef",
                  "data_date": "2026-10-17"
                }
              ]
            }
        """.trimIndent()
        val parsed = ManifestParser.parse(valid)
        assertEquals(1, parsed.schema)
        assertEquals(1, parsed.countries.size)
        assertEquals("GB", parsed.countries[0].iso2)
        assertEquals(listOf(234, 235), parsed.countries[0].mccs)
    }

    // =========================================================================
    // Minimal self-contained fakes
    // =========================================================================

    private class RegressionFakeKnownTowerDao(
        private val throwOnInsert: RuntimeException? = null
    ) : KnownTowerDao {
        private val towers = ConcurrentHashMap<String, KnownTowerEntity>()
        var insertCalls: Int = 0
            private set

        private fun key(mcc: Int, mnc: Int, lac: Int, cid: Int) = "$mcc:$mnc:$lac:$cid"

        override suspend fun findTower(mcc: Int, mnc: Int, lac: Int, cid: Int): KnownTowerEntity? =
            towers[key(mcc, mnc, lac, cid)]

        override fun observeTower(mcc: Int, mnc: Int, lac: Int, cid: Int): Flow<KnownTowerEntity?> =
            flowOf(towers[key(mcc, mnc, lac, cid)])

        override suspend fun insertTowers(towers: List<KnownTowerEntity>) {
            insertCalls++
            throwOnInsert?.let { throw it }
            for (t in towers) {
                this.towers[key(t.mcc, t.mnc, t.lac, t.cid)] = t
            }
        }

        override suspend fun getTowerCount(): Int = towers.size
        override suspend fun getTowerCountByCountry(mcc: Int): Int = towers.values.count { it.mcc == mcc }
        override suspend fun getTowerCountByCountries(mccs: List<Int>): Int = towers.values.count { it.mcc in mccs }
        override suspend fun deleteTowersByCountry(mcc: Int) {
            towers.entries.removeIf { it.value.mcc == mcc }
        }
        override suspend fun deleteTowersByCountries(mccs: List<Int>) {
            towers.entries.removeIf { it.value.mcc in mccs }
        }
        override suspend fun deleteStaleTowers(mccs: List<Int>, importTimestamp: Long): Int {
            var removed = 0
            val it = towers.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.value.mcc in mccs && e.value.updated < importTimestamp) {
                    it.remove()
                    removed++
                }
            }
            return removed
        }
        override suspend fun getInstalledCountries(): List<Int> = towers.values.map { it.mcc }.distinct().sorted()
        override suspend fun getTowerCountsByCountry(): List<CountryTowerCount> =
            towers.values.groupBy { it.mcc }.map { (mcc, list) -> CountryTowerCount(mcc, list.size) }.sortedBy { it.mcc }
        override suspend fun findTowersInArea(
            minLat: Double, maxLat: Double, minLng: Double, maxLng: Double, limit: Int
        ): List<KnownTowerEntity> = emptyList()
    }

    private class RegressionFakeContext : ContextWrapper(null) {
        private val prefsMap = ConcurrentHashMap<String, InMemoryPrefs>()
        private val tempRoot: File = File(System.getProperty("java.io.tmpdir"), "es_reg_${System.nanoTime()}").apply {
            mkdirs()
        }

        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences =
            prefsMap.computeIfAbsent(name) { InMemoryPrefs() }

        override fun getFilesDir(): File = File(tempRoot, "files").apply { mkdirs() }
        override fun getCacheDir(): File = File(tempRoot, "cache").apply { mkdirs() }
    }

    private class InMemoryPrefs : SharedPreferences {
        private val map = ConcurrentHashMap<String, Any>()

        override fun getAll(): MutableMap<String, *> = HashMap(map)
        override fun getString(key: String, defValue: String?): String? = map[key] as? String ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? =
            (map[key] as? Set<String>)?.toMutableSet() ?: defValues
        override fun getInt(key: String, defValue: Int): Int = map[key] as? Int ?: defValue
        override fun getLong(key: String, defValue: Long): Long = map[key] as? Long ?: defValue
        override fun getFloat(key: String, defValue: Float): Float = map[key] as? Float ?: defValue
        override fun getBoolean(key: String, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
        override fun contains(key: String): Boolean = map.containsKey(key)
        override fun edit(): SharedPreferences.Editor = EditorImpl()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private inner class EditorImpl : SharedPreferences.Editor {
            private val pending = HashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String, value: String?): SharedPreferences.Editor = apply { pending[key] = value }
            override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor = apply { pending[key] = values }
            override fun putInt(key: String, value: Int): SharedPreferences.Editor = apply { pending[key] = value }
            override fun putLong(key: String, value: Long): SharedPreferences.Editor = apply { pending[key] = value }
            override fun putFloat(key: String, value: Float): SharedPreferences.Editor = apply { pending[key] = value }
            override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = apply { pending[key] = value }
            override fun remove(key: String): SharedPreferences.Editor = apply { pending[key] = null }
            override fun clear(): SharedPreferences.Editor = apply { clearAll = true }
            override fun commit(): Boolean {
                apply()
                return true
            }
            override fun apply() {
                if (clearAll) map.clear()
                for ((k, v) in pending) {
                    if (v == null) map.remove(k) else map[k] = v
                }
            }
        }
    }
}
