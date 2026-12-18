package com.bp22intel.edgesentinel

import android.content.ContextWrapper
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.*
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.dao.ACKNOWLEDGE_MATCHING_TARGET
import com.bp22intel.edgesentinel.data.local.dao.PRUNE_ALERT_BATCH
import com.bp22intel.edgesentinel.detection.wifi.*
import com.bp22intel.edgesentinel.domain.model.*
import com.bp22intel.edgesentinel.sensor.ReceiverFix
import com.bp22intel.edgesentinel.service.RetentionMaintenance
import com.bp22intel.edgesentinel.service.buildScanAlert
import com.bp22intel.edgesentinel.service.persistScanAlert
import com.bp22intel.edgesentinel.travel.*
import java.io.File
import java.sql.Connection
import java.sql.DriverManager
import kotlinx.coroutines.*
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class Wave4StorageRegressionTest {
    @get:Rule val temp = TemporaryFolder(File("build"))
    private lateinit var db: Connection
    private class LocalContext : ContextWrapper(null) {
        lateinit var root: File
        override fun getNoBackupFilesDir() = root
    }
    private val context = allocateWithoutConstructor(LocalContext::class.java)

    @Before fun setUp() {
        WipeInProgress.resetForTests()
        context.root = temp.root
        db = DriverManager.getConnection("jdbc:sqlite::memory:")
        val schema = File("schemas/com.bp22intel.edgesentinel.data.local.EdgeSentinelDatabase/12.json")
        val tables = JSONObject(schema.readText()).getJSONObject("database").getJSONArray("entities")
        db.createStatement().use { s ->
            for (i in 0 until tables.length()) {
                val table = tables.getJSONObject(i)
                s.execute(table.getString("createSql").replace("\${TABLE_NAME}", table.getString("tableName")))
            }
        }
    }

    @After fun tearDown() {
        WipeInProgress.resetForTests()
        if (::db.isInitialized) db.close()
    }

    private suspend fun withStore(file: File, block: suspend (DataStore<Preferences>) -> Unit) {
        val owner = SupervisorJob()
        try {
            block(PreferenceDataStoreFactory.create(scope = CoroutineScope(owner + Dispatchers.IO)) { file })
        } finally {
            owner.cancelAndJoin()
        }
    }

    private fun execute(sql: String, vararg args: Any?): Int = db.prepareStatement(sql).use { stmt ->
        args.forEachIndexed { index, value -> stmt.setObject(index + 1, value) }
        stmt.executeUpdate()
    }

    private fun ids(sql: String): List<Long> = db.createStatement().use { s ->
        s.executeQuery(sql).use { rows -> buildList { while (rows.next()) add(rows.getLong(1)) } }
    }

    private fun insert(at: Long, target: String? = null, details: String = "{}"): Long {
        execute("""INSERT INTO alerts(timestamp, target_key, threat_type, severity, confidence, summary, details_json, acknowledged)
            VALUES (?, ?, 'FAKE_BTS', 'THREAT', 'HIGH', 'test', ?, 0)""", at, target, details)
        return ids("SELECT last_insert_rowid()").single()
    }

    @Test fun tripOffSurvivesReopenAndWipesOnlyBoundedDataAndLinkedFeedback() = runBlocking {
        val file = File(temp.root, "trip.preferences_pb")
        lateinit var closed: TripScope
        withStore(file) { store ->
            val mode = TravelMode(context, store)
            mode.activate("US")
            val started = mode.state.value
            mode.deactivate()
            assertEquals(TravelState.INACTIVE, mode.state.value.state)
            closed = requireNotNull(mode.state.value.scope())
            assertEquals(started.tripId, closed.tripId)
            assertEquals(started.entryTimestamp, closed.entryTimestamp)
        }
        withStore(file) { store ->
            val restored = TravelMode(context, store)
            restored.initialize()
            assertEquals(TravelState.INACTIVE, restored.state.value.state)
            val scope = requireNotNull(restored.state.value.scope(closed.exitTimestamp + 90_000))
            assertEquals(closed, scope)
            val before = insert(scope.entryTimestamp - 1)
            val during = insert(scope.entryTimestamp)
            insert(scope.exitTimestamp)
            val after = insert(scope.exitTimestamp + 1)
            val feedback = "INSERT INTO alert_feedback(alert_id,timestamp,threat_type,feedback,details_snapshot) VALUES (?,?,'FAKE_BTS','true','{}')"
            execute(feedback, during, scope.exitTimestamp + 100)
            execute(feedback, before, scope.entryTimestamp)
            execute(feedback, after, scope.exitTimestamp + 1)
            execute("INSERT INTO wifi_bssid_sightings VALUES ('key','ssid','bssid',?,?,1,1,'OPEN',0,0)",
                scope.entryTimestamp, scope.exitTimestamp)
            DataWipeManager.runTravelWipe(scope) { sql, args -> execute(sql, *args) }
            assertEquals(listOf(before, after), ids("SELECT id FROM alerts ORDER BY id"))
            assertEquals(listOf(after), ids("SELECT alert_id FROM alert_feedback"))
            assertEquals(listOf(0L), ids("SELECT COUNT(*) FROM wifi_bssid_sightings"))
            restored.forget(scope)
        }
        withStore(file) { store ->
            val mode = TravelMode(context, store)
            mode.initialize()
            assertNull(mode.state.value.scope())
        }
    }

    @Test fun wipeRegistryDropsLiveWifiHistoryIncludingLatestFixAndPreviousScan() {
        val monitor = WifiMonitor(context) { 1_000_000L }
        val ap = ObservedAp("00:01:02:03:04:05", "trip", -51, 2400, SecurityType.OPEN, "[ESS]", 100L)
        monitor.recordSnapshot(WifiScanSnapshot(listOf(ap), 100L))
        monitor.recordSnapshot(WifiScanSnapshot(listOf(ap), 101L, monitor.getHistory(), listOf(100L),
            ReceiverFix(30.0, -97.0, 5.0, 101L)))
        assertEquals(2, monitor.getHistory().size)
        assertNotNull(monitor.latestScan.value.receiverFix)
        WipeCacheRegistry(monitor).clear()
        assertTrue(monitor.getAllObservedAps().isEmpty())
        assertTrue(monitor.getHistory().isEmpty())
        assertTrue(monitor.latestScan.value.accessPoints.isEmpty())
        assertTrue(monitor.latestScan.value.priorHistory.isEmpty())
        assertNull(monitor.latestScan.value.receiverFix)
    }

    @Test fun failedCloseNeverDeletesFilesAndLeavesDurablePanicRecoveryMarker() = runBlocking {
        val file = temp.newFile("database.db").apply { writeText("still open") }
        assertTrue(WipeInProgress.claimPanic())
        // The production view model syncs this before attempting to stop writers or close either DB.
        PendingPanicWipe.mark(context)
        var calls = 0
        val sequence = PanicWipeSequence(stopService = { true }, cancelWorker = { true }, writersActive = { false },
            closeDatabase = { check(PendingPanicWipe.pending(context)); error("close refused") },
            wipe = { calls++; SecureDeleter(passes = 0).wipe(listOf(file)) })
        val result = sequence.run()
        assertFalse(result.success)
        assertTrue(result.errors.any { "close refused" in it })
        assertFalse(sequence.databaseClosed)
        assertEquals(0, calls)
        assertEquals("still open", file.readText())
        val nextLaunch = allocateWithoutConstructor(LocalContext::class.java).apply { root = temp.root }
        assertTrue(PendingPanicWipe.pending(nextLaunch))
        assertTrue(WipeInProgress.panicActive)
    }

    @Test fun startupPruningReopensPersistedFourteenAndThirtyDayPolicies() = runBlocking {
        val day = 86_400_000L
        val now = 60 * day
        for (days in listOf(14, 30)) {
            execute("DELETE FROM alerts")
            val file = File(temp.root, "retention$days.preferences_pb")
            withStore(file) { store -> store.edit { it[intPreferencesKey("alert_retention_days")] = days } }
            insert(now - days * day - 1)
            val boundary = insert(now - days * day)
            val keep = insert(now - 10 * day)
            withStore(file) { store ->
                RetentionMaintenance.pruneAlerts(store, now) { cutoff -> execute(PRUNE_ALERT_BATCH, cutoff) }
            }
            assertEquals(listOf(boundary, keep), ids("SELECT id FROM alerts ORDER BY id"))
        }
    }

    @Test fun exactTargetQueryIgnoresMccLongerCidOtherRadioAndNullKeys() = runBlocking {
        suspend fun save(cid: Int, radio: NetworkType): Long {
            val cell = cell(cid, radio)
            val result = DetectionResult(ThreatType.FAKE_BTS, 9.0, Confidence.HIGH, "test",
                mapOf("cid" to cid.toString(), "mcc" to "310", "radio" to radio.name))
            val alert = buildScanAlert(result, ThreatLevel.THREAT, 1L, listOf(cell), false, "UNKNOWN")
            assertEquals(cell.identity.key, alert.targetKey)
            return insert(alert.timestamp, alert.targetKey, alert.detailsJson)
        }
        val a = save(310, NetworkType.LTE)
        val b = save(310, NetworkType.LTE)
        save(3109, NetworkType.LTE)
        save(77, NetworkType.LTE)
        save(310, NetworkType.WCDMA)
        val unresolved = insert(1, details = """{"mcc":310}""")
        insert(2)
        assertEquals(2, execute(ACKNOWLEDGE_MATCHING_TARGET, a))
        assertEquals(listOf(a, b), ids("SELECT id FROM alerts WHERE acknowledged=1 ORDER BY id"))
        assertEquals(1, execute(ACKNOWLEDGE_MATCHING_TARGET, unresolved))
    }

    @Test fun concurrentScanDeliveriesUseInsertedRowIdsAndDistinctNotificationSlots() = runBlocking {
        val raw = Alert(timestamp = 123L, threatType = ThreatType.FAKE_BTS, severity = ThreatLevel.THREAT,
            confidence = Confidence.HIGH, summary = "same scan", detailsJson = "{}", cellId = 310L)
        // Include two real row IDs with equal Long.hashCode(): 1 and 2^32.
        val first = persistScanAlert(raw) { insert(it.timestamp) }
        execute("UPDATE sqlite_sequence SET seq=4294967295 WHERE name='alerts'")
        val deliveries = listOf(first) + (1..32).map {
            async(Dispatchers.Default) {
                persistScanAlert(raw) { alert -> synchronized(db) { insert(alert.timestamp) } }
            }
        }.awaitAll()
        assertEquals(deliveries.size, deliveries.map { it.notificationId }.distinct().size)
        assertEquals(deliveries.size, deliveries.map { it.tag }.distinct().size)
        assertEquals(ids("SELECT id FROM alerts ORDER BY id"), deliveries.map { it.alert.id }.sorted())
        for (delivery in deliveries) {
            assertTrue(delivery.alert.id > 0)
            assertEquals("edgesentinel://alert_detail/${delivery.alert.id}", delivery.link)
            assertEquals("alert:${delivery.alert.id}", delivery.tag)
        }
        assertTrue(runCatching { persistScanAlert(raw) { 0L } }.isFailure)
    }
}
