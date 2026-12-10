/*
 * Edge Sentinel — Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.tower

import android.content.Context
import android.content.SharedPreferences
import android.os.StatFs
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
        const val BUNDLED_TOWER_DATA_VERSION = 3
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
            if (dir == null || !dir.exists()) return true
            val stat = StatFs(dir.absolutePath)
            stat.availableBytes >= requiredBytes
        } catch (_: Throwable) {
            // StatFs or filesDir may be unavailable in pure JVM unit tests
            true
        }
    }

    /**
     * Import towers from a CSV (or gzip-compressed CSV) stream.
     *
     * Supports two formats:
     * - Full OpenCelliD (14 cols): radio,mcc,mnc,lac,cid,unit,lon,lat,range,samples,...
     * - Slim bundled (9 cols):     radio,mcc,mnc,lac,cid,lon,lat,range,samples
     *
     * Automatically detects gzip streams via magic bytes (0x1F 0x8B), detects
     * CSV layout via header row / column count / coordinate bounds, stamps
     * every row with [importTimestamp], and returns the number of rows imported.
     */
    suspend fun importFromCsv(
        inputStream: InputStream,
        filterMcc: Int? = null,
        importTimestamp: Long = System.currentTimeMillis()
    ): Int {
        return dbMutex.withLock {
            importFromCsvInternal(inputStream, filterMcc, importTimestamp)
        }
    }

    private suspend fun importFromCsvInternal(
        inputStream: InputStream,
        filterMcc: Int? = null,
        importTimestamp: Long = System.currentTimeMillis()
    ): Int = withContext(ioDispatcher) {
        val label = filterMcc?.let { MCC_COUNTRIES[it] ?: "MCC $it" } ?: "Towers"
        _importProgress.value = ImportProgress(
            mcc = filterMcc ?: 0,
            countryName = label,
            totalRows = 0,
            importedRows = 0,
            status = ImportStatus.PARSING
        )

        val batch = mutableListOf<KnownTowerEntity>()
        var importedCount = 0
        var isSlimFormat: Boolean? = null

        try {
            val buffered = BufferedInputStream(inputStream, 8192)
            buffered.mark(4)
            val b1 = buffered.read()
            val b2 = buffered.read()
            buffered.reset()
            val isGzip = (b1 == 0x1f && b2 == 0x8b)

            val dataStream: InputStream = if (isGzip) {
                GZIPInputStream(buffered)
            } else {
                buffered
            }

            dataStream.use { effectiveStream ->
                BufferedReader(InputStreamReader(effectiveStream, Charsets.UTF_8)).use { reader ->
                    var firstLine = true
                    var separator = ','

                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isBlank()) continue

                        if (firstLine) {
                            firstLine = false
                            separator = if (line.count { it == '\t' } > line.count { it == ',' }) '\t' else ','
                            val headerParts = line.split(separator)
                            val firstField = headerParts[0].trim().trim('"').lowercase()
                            if (firstField == "radio") {
                                val col5Header = headerParts.getOrNull(5)?.trim()?.trim('"')?.lowercase()
                                isSlimFormat = when (col5Header) {
                                    "lon", "longitude" -> true
                                    "unit" -> false
                                    else -> headerParts.size <= 9
                                }
                                continue
                            }
                        }

                        val entity: KnownTowerEntity? = try {
                            parseCsvLine(
                                line = line,
                                separator = separator,
                                isSlimHint = isSlimFormat,
                                filterMcc = filterMcc,
                                importTimestamp = importTimestamp,
                                onFormatDetected = { detected -> isSlimFormat = detected }
                            )
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: NumberFormatException) {
                            null
                        } catch (_: IndexOutOfBoundsException) {
                            null
                        }

                        if (entity != null) {
                            batch.add(entity)
                        }

                        // Flush OUTSIDE the per-line CSV parse try/catch so SQLite or
                        // CancellationException errors propagate immediately without OOM.
                        if (batch.size >= 5000) {
                            _importProgress.value = _importProgress.value?.copy(
                                status = ImportStatus.IMPORTING
                            )
                            knownTowerDao.insertTowers(batch.toList())
                            importedCount += batch.size
                            batch.clear()
                            _importProgress.value = _importProgress.value?.copy(
                                importedRows = importedCount
                            )
                        }
                    }
                }
            }

            if (batch.isNotEmpty()) {
                _importProgress.value = _importProgress.value?.copy(
                    status = ImportStatus.IMPORTING
                )
                knownTowerDao.insertTowers(batch.toList())
                importedCount += batch.size
                batch.clear()
            }

            if (importedCount == 0) {
                _importProgress.value = _importProgress.value?.copy(
                    importedRows = 0,
                    status = ImportStatus.ERROR
                )
                throw IOException("No valid tower records found in CSV")
            }

            _importProgress.value = _importProgress.value?.copy(
                importedRows = importedCount,
                status = ImportStatus.COMPLETE
            )
            importedCount
        } catch (e: CancellationException) {
            _importProgress.value = null
            throw e
        } catch (e: Exception) {
            _importProgress.value = _importProgress.value?.copy(
                importedRows = importedCount,
                status = ImportStatus.ERROR
            )
            throw e
        }
    }

    private fun parseCsvLine(
        line: String,
        separator: Char,
        isSlimHint: Boolean?,
        filterMcc: Int?,
        importTimestamp: Long,
        onFormatDetected: (Boolean) -> Unit
    ): KnownTowerEntity? {
        val parts = line.split(separator)
        if (parts.size < 9) return null

        val radio = parts[0].trim().trim('"')
        val mcc = parts[1].trim().toIntOrNull() ?: return null
        val mnc = parts[2].trim().toIntOrNull() ?: return null
        val lac = parts[3].trim().toIntOrNull() ?: return null
        val cid = parts[4].trim().toIntOrNull() ?: return null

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
        if (filterMcc != null && mcc != filterMcc) return null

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

                if (storedVersion >= BUNDLED_TOWER_DATA_VERSION) {
                    logD(
                        "TowerDB",
                        "Bundled tower database is up to date (version $storedVersion), skipping auto-import"
                    )
                    return@withContext
                }

                // Preflight check: require at least 256 MB free for SQLite + WAL expansion of US+CA bundle
                if (!hasEnoughStorage(256L * 1024L * 1024L)) {
                    throw IOException("Not enough storage space to import built-in tower database")
                }

                try {
                    logD(
                        "TowerDB",
                        "Auto-importing bundled tower database (current=$storedVersion, target=$BUNDLED_TOWER_DATA_VERSION)..."
                    )
                    val importStamp = System.currentTimeMillis()

                    // Mark-and-sweep: import new US and Canada rows first with importStamp so
                    // live TowerVerifier queries never see an empty database mid-upgrade.
                    val usImported = openBundledAsset("us_towers.csv.gz").use { usStream ->
                        BufferedInputStream(usStream).use { buffered ->
                            GZIPInputStream(buffered).use { usGzipStream ->
                                importFromCsvInternal(usGzipStream, null, importStamp)
                            }
                        }
                    }

                    val caImported = openBundledAsset("ca_towers.csv.gz").use { caStream ->
                        BufferedInputStream(caStream).use { buffered ->
                            GZIPInputStream(buffered).use { caGzipStream ->
                                importFromCsvInternal(caGzipStream, null, importStamp)
                            }
                        }
                    }

                    // Sweep stale bundle-owned rows (US 310..316 and CA 302) only after both
                    // imports succeed. Non-base country towers are never touched.
                    if (usImported + caImported > 0) {
                        knownTowerDao.deleteStaleTowers(BUNDLED_MCCS, importStamp)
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

    suspend fun deleteStaleTowers(mccs: List<Int>, importTimestamp: Long): Int {
        if (mccs.isEmpty()) return 0
        return dbMutex.withLock {
            knownTowerDao.deleteStaleTowers(mccs, importTimestamp)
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
    suspend fun lookupTrust(mcc: Int, mnc: Int, lac: Int, cid: Int): Float? {
        val tower = knownTowerDao.findTower(mcc, mnc, lac, cid) ?: return null
        return tower.trustScore
    }

    /**
     * Look up a tower's full record from the bundled OpenCelliD database.
     * Returns null if the tower is not found. Use this to obtain geographic
     * coordinates (latitude / longitude) for display on the tower location map.
     */
    suspend fun lookupTower(mcc: Int, mnc: Int, lac: Int, cid: Int): KnownTowerEntity? {
        return knownTowerDao.findTower(mcc, mnc, lac, cid)
    }

    suspend fun deleteCountry(mcc: Int) {
        if (isBaseMcc(mcc)) return // Base countries are not removable
        dbMutex.withLock {
            knownTowerDao.deleteTowersByCountry(mcc)
        }
    }

    suspend fun deleteCountries(mccs: List<Int>) {
        val nonBase = mccs.filterNot { isBaseMcc(it) }
        if (nonBase.isNotEmpty()) {
            dbMutex.withLock {
                knownTowerDao.deleteTowersByCountries(nonBase)
            }
        }
    }
}
