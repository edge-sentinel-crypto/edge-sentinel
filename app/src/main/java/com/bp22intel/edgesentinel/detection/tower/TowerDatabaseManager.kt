/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.tower

import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.entity.TowerGenerationEntity
import com.bp22intel.edgesentinel.data.local.entity.TowerSequence
import com.bp22intel.edgesentinel.domain.model.normalizeRadio
import kotlinx.coroutines.ensureActive
import android.content.Context
import android.content.SharedPreferences
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.data.local.entity.KnownTowerEntity
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.util.zip.GZIPInputStream
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class TowerDatabaseManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val knownTowerDao: KnownTowerDao
) {
    var ioDispatcher: CoroutineDispatcher = Dispatchers.IO

    constructor(
        context: Context,
        knownTowerDao: KnownTowerDao,
        ioDispatcher: CoroutineDispatcher
    ) : this(context, knownTowerDao) {
        this.ioDispatcher = ioDispatcher
    }
    companion object {
        const val BUNDLED_TOWER_DATA_VERSION = 4
        const val KEY_BUNDLED_TOWER_DATA_VERSION = "bundled_tower_data_version"
        const val PREFS_NAME = "tower_database_prefs"
        const val BUNDLED_DATA_DATE = "2026-10-17"

        /**
         * Mobile Country Codes for the United States (MCC 310 to 316) bundled in us_towers.csv.gz.
         */
        val US_MCCS = (310..316).toList()

        /**
         * Mobile Country Codes for Canada (MCC 302) bundled in ca_towers.csv.gz.
         */
        val CA_MCCS = listOf(302)

        /**
         * All MCCs owned by the bundled base data.
         */
        // The packaged US asset has no MCC 316 rows. Never sweep an absent MCC.
        val BUNDLE_COUNTS = mapOf(310 to 2156924, 311 to 584829, 312 to 197, 313 to 5375,
            314 to 258, 315 to 3, 302 to 60138)
        val BUNDLED_MCCS = US_MCCS + CA_MCCS

        fun isBaseMcc(mcc: Int): Boolean = mcc in BUNDLED_MCCS

        fun isBaseCountry(iso2: String): Boolean =
            iso2.equals("US", ignoreCase = true) || iso2.equals("CA", ignoreCase = true)

        // MCC to country name mapping for UI
        val MCC_COUNTRIES = mapOf(
            310 to "United States", 311 to "United States", 312 to "United States",
            313 to "United States", 314 to "United States", 315 to "United States",
            316 to "United States",
            302 to "Canada",
            234 to "United Kingdom", 235 to "United Kingdom",
            262 to "Germany",
            208 to "France",
            222 to "Italy",
            440 to "Japan", 441 to "Japan",
            450 to "South Korea",
            460 to "China",
            520 to "Thailand",
            510 to "Indonesia",
            515 to "Philippines",
            425 to "Israel",
            420 to "Saudi Arabia",
            424 to "United Arab Emirates",
            286 to "Turkey",
            602 to "Egypt",
            250 to "Russia",
            257 to "Belarus",
            432 to "Iran",
            467 to "North Korea",
            734 to "Venezuela",
            414 to "Myanmar"
        )

        // Countries from travel mode profiles (high priority)
        val PRIORITY_MCCS = listOf(460, 250, 432, 424, 420, 467, 286, 602, 425, 257, 734, 414)
    }

    private val dbMutex = Mutex()

    private val _importProgress = MutableStateFlow<ImportProgress?>(null)
    val importProgress: StateFlow<ImportProgress?> = _importProgress.asStateFlow()

    val isMutationInProgress: Boolean
        get() = dbMutex.isLocked

    data class ImportProgress(
        val mcc: Int,
        val countryName: String,
        val totalRows: Int,
        val importedRows: Int,
        val status: ImportStatus
    )

    enum class ImportStatus { DOWNLOADING, PARSING, IMPORTING, COMPLETE, ERROR }

    data class CountryDatabaseInfo(
        val mcc: Int,
        val countryName: String,
        val towerCount: Int,
        val isInstalled: Boolean
    )

    suspend fun getInstalledMccs(): Set<Int> = knownTowerDao.getInstalledMccs().toSet()

    suspend fun getInstalledCountries(): List<CountryDatabaseInfo> {
        val countsByMcc = knownTowerDao.getTowerCountsByCountry().associate { it.mcc to it.towerCount }
        val installed = countsByMcc.keys
        val allMccs = (MCC_COUNTRIES.keys + installed).distinct()
        return allMccs.map { mcc ->
            val count = countsByMcc[mcc] ?: 0
            CountryDatabaseInfo(
                mcc = mcc,
                countryName = MCC_COUNTRIES[mcc] ?: "MCC $mcc",
                towerCount = count,
                isInstalled = count > 0
            )
        }.sortedBy { it.countryName }
    }

    suspend fun getTotalTowerCount(): Int = knownTowerDao.getTowerCount()

    fun hasEnoughStorage(requiredBytes: Long, targetDir: File? = null): Boolean {
        if (requiredBytes <= 0L) return true
        return try {
            val dir = targetDir ?: context.filesDir
            if (dir == null || !dir.exists()) return false
            // Do not count reclaimable cache: the in-progress gzip may itself be cached.
            @android.annotation.SuppressLint("UsableSpace")
            val free = dir.usableSpace
            free >= requiredBytes
        } catch (_: Exception) {
            false
        }
    }

    suspend fun generations() = knownTowerDao.generations().associateBy { it.mcc }

    suspend fun importFromCsv(inputStream: InputStream, filterMcc: Int? = null,
        importTimestamp: Long = System.currentTimeMillis()): Int =
        publish(filterMcc?.let { setOf(it) }, "manual", null, timestamp = importTimestamp) {
            consume(inputStream, filterMcc?.let { setOf(it) })
        }

    suspend fun importCountry(stream: InputStream, entry: CountryManifestEntry, packVersion: Long = 0,
        expectedCounts: Map<Int, Int>? = null): Int {
        val allowed = entry.mccs.toSet()
        require(allowed.isNotEmpty() && allowed.none(::isBaseMcc) && allowed.size == entry.mccs.size)
        return publish(allowed, if (packVersion > 0) "offline" else "mirror", entry.dataDate,
            entry.rows, entry.sha256, packVersion, expectedCounts) { consume(stream, allowed) }
    }

    suspend fun importDirect(entry: CountryManifestEntry, download: suspend (Int) -> DownloadResult): Int {
        val allowed = entry.mccs.toSet()
        require(allowed.isNotEmpty() && allowed.none(::isBaseMcc))
        return publish(allowed, "direct", java.time.LocalDate.now().toString()) {
            for (mcc in allowed) {
                when (val result = download(mcc)) {
                    is DownloadResult.Success -> result.stream.use { consume(it, setOf(mcc)) }
                    is DownloadResult.Failure -> throw IOException("Partial install: MCC $mcc: ${result.message}")
                }
            }
        }
    }

    private inner class Stage(val id: Long, val timestamp: Long) {
        val accepted = mutableMapOf<Int, Int>()
        val rejected = mutableMapOf<Int, Int>()
        var total = 0
        suspend fun consume(stream: InputStream, allowed: Set<Int>?) {
            val batch = ArrayList<KnownTowerEntity>(5000)
            suspend fun flush() {
                if (batch.isEmpty()) return
                kotlinx.coroutines.currentCoroutineContext().ensureActive()
                knownTowerDao.insertTowers(batch.toList())
                batch.clear()
                _importProgress.value = _importProgress.value?.copy(importedRows = total, status = ImportStatus.IMPORTING)
            }
            stream.buffered().use { buffered ->
                buffered.mark(2)
                val gzip = buffered.read() == 0x1f && buffered.read() == 0x8b
                buffered.reset()
                val data = if (gzip) GZIPInputStream(buffered) else buffered
                BoundedTowerStream(data).bufferedReader().use { reader ->
                    var first = true
                    var slim: Boolean? = null
                    var separator = ','
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isBlank()) continue
                        if (first) {
                            first = false
                            if (line.count { it == '\t' } > line.count { it == ',' }) separator = '\t'
                            val header = line.split(separator)
                            if (header.first().trim().trim('"').equals("radio", true)) {
                                slim = header.getOrNull(5)?.trim()?.trim('"')?.lowercase() in listOf("lon", "longitude")
                                continue
                            }
                        }
                        val tower = parseCsvLine(line, separator, slim, timestamp) { slim = it }
                        if (tower == null || (allowed != null && tower.mcc !in allowed)) {
                            val mcc = tower?.mcc ?: line.split(separator).getOrNull(1)?.toIntOrNull() ?: -1
                            val bucket = mcc.takeIf { it in 1..999 } ?: -1
                            rejected[bucket] = (rejected[bucket] ?: 0) + 1
                            continue
                        }
                        accepted[tower.mcc] = (accepted[tower.mcc] ?: 0) + 1
                        batch.add(tower.copy(generationId = id))
                        total++
                        if (batch.size == 5000) flush()
                    }
                }
            }
            flush()
        }
    }

    private suspend fun publish(expected: Set<Int>?, source: String, date: String?, rows: Int? = null,
        digest: String? = null, version: Long = 0, counts: Map<Int, Int>? = null,
        timestamp: Long = System.currentTimeMillis(), load: suspend Stage.() -> Unit): Int =
        withContext(ioDispatcher) { dbMutex.withLock { publishLocked(expected, source, date, rows, digest, version, counts, timestamp, load) } }

    private suspend fun publishLocked(expected: Set<Int>?, source: String, date: String?, rows: Int? = null,
        digest: String? = null, version: Long = 0, counts: Map<Int, Int>? = null,
        timestamp: Long = System.currentTimeMillis(), load: suspend Stage.() -> Unit): Int = WipeInProgress.access {
        val old = generations()
        if (version > 0) require(expected!!.all { version > (old[it]?.packVersion ?: 0) }) { "Pack version rollback" }
        val stage = Stage(knownTowerDao.allocate(TowerSequence()), timestamp)
        _importProgress.value = ImportProgress(0, source, rows ?: 0, 0, ImportStatus.PARSING)
        // A crash or failed direct refresh must not turn an old date into a complete update.
        if (expected != null && source == "direct") knownTowerDao.markPartial(expected.toList())
        try {
            stage.load()
            require(stage.total > 0 && stage.rejected.isEmpty()) { "Invalid or unexpected tower rows by MCC: ${stage.rejected}" }
            require(expected == null || stage.accepted.keys == expected) { "Incomplete MCC coverage" }
            require(rows == null || rows == stage.total) { "Tower row count mismatch" }
            require(counts == null || counts == stage.accepted) { "MCC row count mismatch" }
            val unique = knownTowerDao.stagedCounts(stage.id).associate { it.mcc to it.towerCount }
            require(unique.keys == stage.accepted.keys && unique.all { (mcc, n) -> n in 1..stage.accepted.getValue(mcc) })
            if (!hasEnoughStorage(16L * 1024 * 1024)) throw IOException("Insufficient storage to activate towers")
            val metadata = unique.map { (mcc, n) ->
                val previous = old[mcc]
                TowerGenerationEntity(mcc, stage.id, stage.accepted.getValue(mcc), stage.rejected[mcc] ?: 0,
                    n, date, source, digest, maxOf(version, previous?.packVersion ?: 0),
                    previousId = previous?.generationId?.takeIf { source == "offline" }, previousDate = previous?.dataDate)
            }
            kotlinx.coroutines.currentCoroutineContext().ensureActive()
            // Room wraps the list insertion in a single transaction. Never discard after commit.
            withContext(kotlinx.coroutines.NonCancellable) { knownTowerDao.activate(metadata) }
        } catch (t: Throwable) {
            withContext(kotlinx.coroutines.NonCancellable) { runCatching { knownTowerDao.discard(stage.id) } }
            _importProgress.value = _importProgress.value?.copy(status = ImportStatus.ERROR)
            throw t
        }
        _importProgress.value = _importProgress.value?.copy(status = ImportStatus.COMPLETE)
        // Cleanup cannot alter the just-published generation, even after a clock rollback.
        if (source != "offline") runCatching { knownTowerDao.deleteStaleTowers(stage.accepted.keys.toList(), stage.id) }
        stage.total
    }

    suspend fun rollbackOffline(mccs: Set<Int>) = dbMutex.withLock {
        val all = generations().values
        val current = all.filter { it.mcc in mccs }
        require(current.isNotEmpty() && current.size == mccs.size && current.map { it.generationId }.distinct().size == 1)
        require(all.filter { it.generationId == current.first().generationId }.map { it.mcc }.toSet() == mccs)
        val restored = current.map { row ->
            val id = requireNotNull(row.previousId)
            val count = knownTowerDao.stagedCounts(id).single { it.mcc == row.mcc }.towerCount
            row.copy(generationId = id, accepted = count, uniqueRows = count, source = "rollback", digest = null,
                dataDate = row.previousDate, previousId = null, previousDate = null)
        }
        knownTowerDao.activate(restored)
    }

    private fun parseCsvLine(
        line: String,
        separator: Char,
        isSlimHint: Boolean?,
        importTimestamp: Long,
        onFormatDetected: (Boolean) -> Unit
    ): KnownTowerEntity? {
        val parts = line.split(separator)
        if (parts.size < 9) return null

        val radio = normalizeRadio(parts[0].trim().trim('"'))
        val mcc = parts[1].trim().toIntOrNull() ?: return null
        val mnc = parts[2].trim().toIntOrNull() ?: return null
        val lac = parts[3].trim().toIntOrNull() ?: return null
        val cid = parts[4].trim().toLongOrNull() ?: return null
        // The platform reserves Int.MAX_VALUE on live reads, not in reference CSVs.
        // 25 bundled NR records use this numeric value.
        if (mcc !in 1..999 || mnc !in 0 until Int.MAX_VALUE || lac !in 0 until Int.MAX_VALUE ||
            cid !in 0..0xfffffffffL) return null

        val isSlim = isSlimHint ?: run {
            val detected = when {
                parts.size == 9 -> true
                parts.size >= 11 -> false
                else -> {
                    val slimLon = parts[5].trim().toDoubleOrNull()
                    val slimLat = parts[6].trim().toDoubleOrNull()
                    val fullLon = parts[6].trim().toDoubleOrNull()
                    val fullLat = parts.getOrNull(7)?.trim()?.toDoubleOrNull()
                    val slimValid = slimLon != null && slimLat != null &&
                        slimLat in -90.0..90.0 && slimLon in -180.0..180.0
                    val fullValid = fullLon != null && fullLat != null &&
                        fullLat in -90.0..90.0 && fullLon in -180.0..180.0
                    slimValid && !fullValid
                }
            }
            onFormatDetected(detected)
            detected
        }

        val lon: Double
        val lat: Double
        val range: Int
        val samples: Int

        if (isSlim) {
            // Slim: radio,mcc,mnc,lac,cid,lon,lat,range,samples
            lon = parts[5].trim().toDoubleOrNull() ?: return null
            lat = parts[6].trim().toDoubleOrNull() ?: return null
            range = parts[7].trim().toIntOrNull() ?: 1000
            samples = parts[8].trim().toIntOrNull() ?: 0
        } else {
            // Full: radio,mcc,mnc,lac,cid,unit,lon,lat,range,samples,...
            lon = parts[6].trim().toDoubleOrNull() ?: return null
            lat = parts[7].trim().toDoubleOrNull() ?: return null
            range = parts[8].trim().toIntOrNull() ?: 1000
            samples = parts.getOrNull(9)?.trim()?.toIntOrNull() ?: 0
        }

        if (lat !in -90.0..90.0 || lon !in -180.0..180.0) return null

        return KnownTowerEntity(
            mcc = mcc,
            mnc = mnc,
            lac = lac,
            cid = cid,
            latitude = lat,
            longitude = lon,
            range = range,
            radio = radio,
            samples = samples,
            updated = importTimestamp
        )
    }

    internal var assetOpener: ((String) -> InputStream)? = null

    internal fun getPrefs(): SharedPreferences {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val legacy = context.getSharedPreferences("edge_sentinel", Context.MODE_PRIVATE)
        if (!prefs.contains(KEY_BUNDLED_TOWER_DATA_VERSION) && legacy.contains(KEY_BUNDLED_TOWER_DATA_VERSION)) {
            val editor = prefs.edit()
            editor.putInt(
                KEY_BUNDLED_TOWER_DATA_VERSION,
                legacy.getInt(KEY_BUNDLED_TOWER_DATA_VERSION, 0)
            )
            for ((key, value) in legacy.all) {
                if (key.startsWith("installed_date_") && value is String && !prefs.contains(key)) {
                    editor.putString(key, value)
                }
            }
            editor.apply()
        }
        return prefs
    }

    fun getInstalledDate(iso2: String): String? {
        val prefs = getPrefs()
        val key = "installed_date_${iso2.uppercase()}"
        if (prefs.contains(key)) {
            return prefs.getString(key, null)
        }
        if (isBaseCountry(iso2)) {
            return BUNDLED_DATA_DATE
        }
        return null
    }

    fun setInstalledDate(iso2: String, dataDate: String) {
        getPrefs().edit().putString("installed_date_${iso2.uppercase()}", dataDate).apply()
    }

    fun removeInstalledDate(iso2: String) {
        getPrefs().edit().remove("installed_date_${iso2.uppercase()}").apply()
    }

    private fun openBundledAsset(fileName: String = "us_towers.csv.gz"): InputStream {
        return assetOpener?.invoke(fileName) ?: context.assets.open(fileName)
    }

    /**
     * Returns the currently stored bundled tower database version, or 0 if none is stored.
     */
    fun getStoredBundledVersion(): Int {
        val prefs = getPrefs()
        return prefs.getInt(KEY_BUNDLED_TOWER_DATA_VERSION, 0)
    }

    /**
     * Returns the effective bundled tower database version:
     * - Stored version in SharedPreferences if present.
     * - Version 1 if towers are loaded but no version was recorded (legacy install).
     * - Version 0 if no towers are loaded and no version was recorded (fresh install).
     */
    suspend fun getEffectiveBundledVersion(): Int {
        val prefs = getPrefs()
        return if (prefs.contains(KEY_BUNDLED_TOWER_DATA_VERSION)) {
            prefs.getInt(KEY_BUNDLED_TOWER_DATA_VERSION, 0)
        } else if (knownTowerDao.getTowerCount() > 0) {
            1
        } else {
            0
        }
    }

    private fun logD(tag: String, msg: String) {
        try {
            android.util.Log.d(tag, msg)
        } catch (_: RuntimeException) {
            // Android stub in unit tests
        }
    }

    private fun logE(tag: String, msg: String, tr: Throwable? = null) {
        try {
            if (tr != null) android.util.Log.e(tag, msg, tr) else android.util.Log.e(tag, msg)
        } catch (_: RuntimeException) {
            // Android stub in unit tests
        }
    }

    /**
     * Auto-import bundled tower data from APK assets on first launch or update.
     * The bundle owns MCCs 310 to 316 (US) and 302 (CA).
     * If an update is available (bundled version > stored version), previous bundle-owned
     * towers are removed and replaced with the updated bundle.
     * Non-base towers imported for other countries are preserved.
     * Guarded with a Mutex to ensure single-flight execution.
     */
    suspend fun autoImportBundledData() {
        dbMutex.withLock {
            withContext(ioDispatcher) {
                val prefs = getPrefs()
                val totalTowers = knownTowerDao.getTowerCount()
                val storedVersion = if (prefs.contains(KEY_BUNDLED_TOWER_DATA_VERSION)) {
                    prefs.getInt(KEY_BUNDLED_TOWER_DATA_VERSION, 0)
                } else if (totalTowers > 0) {
                    // An existing install with towers loaded but no stored version counts as version 1
                    1
                } else {
                    0
                }

                while (knownTowerDao.collectOrphans() > 0) kotlinx.coroutines.currentCoroutineContext().ensureActive()
                if (storedVersion >= BUNDLED_TOWER_DATA_VERSION && totalTowers > 0 &&
                    (assetOpener != null || generations().keys.containsAll(BUNDLE_COUNTS.keys))) {
                    logD(
                        "TowerDB",
                        "Bundled tower database is up to date (version $storedVersion), skipping auto-import"
                    )
                    return@withContext
                }

                // Preflight check: require at least 512 MiB free for SQLite + WAL expansion of US+CA bundle
                if (!hasEnoughStorage(512L * 1024L * 1024L)) {
                    throw IOException("Not enough storage space to import built-in tower database")
                }

                try {
                    logD(
                        "TowerDB",
                        "Auto-importing bundled tower database (current=$storedVersion, target=$BUNDLED_TOWER_DATA_VERSION)..."
                    )
                    val counts = BUNDLE_COUNTS.takeIf { assetOpener == null }
                    publishLocked(counts?.keys, "bundled", BUNDLED_DATA_DATE, counts = counts) {
                        openBundledAsset("us_towers.csv.gz").use { consume(it, US_MCCS.toSet()) }
                        require(accepted.isNotEmpty())
                        openBundledAsset("ca_towers.csv.gz").use { consume(it, CA_MCCS.toSet()) }
                        require(accepted.containsKey(302))
                    }

                    // Crash-safe: write the new version and dates only after both imports complete successfully
                    prefs.edit()
                        .putInt(KEY_BUNDLED_TOWER_DATA_VERSION, BUNDLED_TOWER_DATA_VERSION)
                        .putString("installed_date_US", BUNDLED_DATA_DATE)
                        .putString("installed_date_CA", BUNDLED_DATA_DATE)
                        .apply()

                    logD(
                        "TowerDB",
                        "Auto-import complete: ${knownTowerDao.getTowerCount()} towers (version $BUNDLED_TOWER_DATA_VERSION)"
                    )
                } catch (e: Exception) {
                    logE("TowerDB", "Auto-import from assets failed", e)
                    throw e
                }
            }
        }
    }

    /**
     * Look up a tower and return its trust score.
     * Returns null if tower is not in the database.
     * Trust score range: 0.0 (low confidence) to 1.0 (high confidence).
     *
     * IMPORTANT: A known tower with high trust REDUCES false positive risk
     * but should NEVER suppress alerts when behavioral evidence (cipher anomaly,
     * downgrade, signal anomaly) is present. The trust score is a soft signal.
     */
    suspend fun lookupTrust(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): Float? {
        val tower = knownTowerDao.findTower(mcc, mnc, lac, cid, radio) ?: return null
        return tower.trustScore
    }

    /**
     * Look up a tower's full record from the bundled OpenCelliD database.
     * Returns null if the tower is not found. Use this to obtain geographic
     * coordinates (latitude / longitude) for display on the tower location map.
     */
    suspend fun lookupTower(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): KnownTowerEntity? {
        return knownTowerDao.findTower(mcc, mnc, lac, cid, radio)
    }

    suspend fun deleteCountry(mcc: Int) {
        if (isBaseMcc(mcc)) return // Base countries are not removable
        dbMutex.withLock {
            knownTowerDao.deleteTowersByCountry(mcc)
            while (knownTowerDao.collectOrphans() > 0) kotlinx.coroutines.currentCoroutineContext().ensureActive()
        }
    }

    suspend fun deleteCountries(mccs: List<Int>) {
        val nonBase = mccs.filterNot { isBaseMcc(it) }
        if (nonBase.isNotEmpty()) {
            dbMutex.withLock {
                knownTowerDao.deleteTowersByCountries(nonBase)
                while (knownTowerDao.collectOrphans() > 0) kotlinx.coroutines.currentCoroutineContext().ensureActive()
            }
        }
    }
}


/** Reject long lines before BufferedReader can allocate an unbounded String. */
private class BoundedTowerStream(input: InputStream) : java.io.FilterInputStream(input) {
    private var line = 0
    private var total = 0L
    override fun read(bytes: ByteArray, off: Int, len: Int): Int {
        val n = super.read(bytes, off, len)
        if (n > 0) {
            total += n
            require(total <= 1024L * 1024 * 1024) { "Tower data too large" }
            for (i in off until off + n) {
                if (bytes[i].toInt() == 10) line = 0 else require(++line <= 4096) { "Tower row too long" }
            }
        }
        return n
    }
}
