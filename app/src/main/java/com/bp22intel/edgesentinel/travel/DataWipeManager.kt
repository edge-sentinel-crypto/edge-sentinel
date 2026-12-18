/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.travel

import android.content.Context
import androidx.sqlite.db.SupportSQLiteDatabase
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.EdgeSentinelDatabase
import com.bp22intel.edgesentinel.data.local.SqlCipherKeyManager
import kotlinx.coroutines.*
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom


enum class WipeScope {
    TRAVEL_DATA,    // Baselines, alert history, and scan data from the trip
    ALL_DATA        // All Edge Sentinel data (panic wipe)
}

data class WipeResult(
    val success: Boolean,
    val filesDeleted: Int,
    val errors: List<String> = emptyList()
) {
    companion object {
        /** success is true only when [errors] is empty. */
        fun of(filesDeleted: Int, errors: List<String>): WipeResult =
            WipeResult(success = errors.isEmpty(), filesDeleted = filesDeleted, errors = errors.toList())
    }
}

/**
 * Overwrites and deletes files. Every failed delete is recorded in [errors];
 * nothing is swallowed. [deleter] is a seam for tests.
 */
class SecureDeleter(
    val errors: MutableList<String> = mutableListOf(),
    private val passes: Int = 3,
    private val deleter: (File) -> Boolean = { it.delete() }
) {
    /** Deletes [targets] (files or directories) and returns a result. */
    fun wipe(targets: List<File>): WipeResult {
        var count = 0
        for (t in targets) {
            if (!t.exists()) continue
            if (t.isDirectory) count += deleteDirectory(t) else if (deleteFile(t)) count++
        }
        return WipeResult.of(count, errors)
    }

    fun deleteDirectory(dir: File): Int {
        var count = 0
        val children = dir.listFiles()
        if (children == null) {
            if (dir.exists()) errors.add("Cannot list directory ${dir.name}")
        } else {
            children.forEach { file ->
                if (file.isDirectory) count += deleteDirectory(file)
                else if (deleteFile(file)) count++
            }
        }
        if (!deleter(dir) && dir.exists()) errors.add("Failed to delete directory ${dir.name}")
        return count
    }

    fun deleteFile(file: File): Boolean {
        if (!file.exists()) return false
        if (!file.isFile) {
            errors.add("Not a regular file, not deleted: ${file.name}")
            return false
        }
        try {
            val length = file.length()
            if (length > 0) {
                val random = SecureRandom()
                val buffer = ByteArray(minOf(length, 8192L).toInt())
                RandomAccessFile(file, "rws").use { raf ->
                    repeat(passes) {
                        raf.seek(0L)
                        var remaining = length
                        while (remaining > 0) {
                            val toWrite = minOf(remaining, buffer.size.toLong()).toInt()
                            random.nextBytes(buffer)
                            raf.write(buffer, 0, toWrite)
                            remaining -= toWrite
                        }
                        raf.fd.sync()
                    }
                }
            }
        } catch (e: Exception) {
            errors.add("Overwrite failed for ${file.name}: ${e.message ?: e.javaClass.simpleName}")
        }
        var threw = false
        val deleted = try { deleter(file) } catch (e: Exception) {
            threw = true
            errors.add("Delete threw for ${file.name}: ${e.message ?: e.javaClass.simpleName}"); false
        }
        if (!deleted || file.exists()) {
            if (!threw) errors.add("Failed to delete file ${file.name}")
            return false
        }
        return true
    }
}

class DataWipeManager(
    private val context: Context,
    private val database: EdgeSentinelDatabase,
    private val caches: WipeCacheRegistry
) {
    companion object {
        private const val RANGE = "timestamp >= ? AND timestamp <= ?"
        val TRAVEL_WIPE_SQL = listOf(
            "DELETE FROM alert_feedback WHERE $RANGE OR alert_id IN (SELECT id FROM alerts WHERE $RANGE)",
            "DELETE FROM alerts WHERE $RANGE",
            "DELETE FROM scans WHERE $RANGE",
            "DELETE FROM cells WHERE last_seen >= ? AND last_seen <= ? OR first_seen BETWEEN ? AND ?",
            "DELETE FROM estimated_tower_positions WHERE last_updated >= ? AND last_updated <= ?",
            "DELETE FROM baselines WHERE updated_at >= ? AND updated_at <= ? OR created_at BETWEEN ? AND ?",
            "DELETE FROM ble_devices WHERE last_seen >= ? AND last_seen <= ? OR first_seen BETWEEN ? AND ?",
            "DELETE FROM wifi_bssid_sightings WHERE last_seen >= ? AND last_seen <= ? OR first_seen BETWEEN ? AND ?",
            "DELETE FROM trusted_networks WHERE added_at >= ? AND added_at <= ?"
        )

        internal fun runTravelWipe(scope: TripScope, exec: (String, Array<Any>) -> Unit) {
            for (sql in TRAVEL_WIPE_SQL) {
                val args = Array<Any>(sql.count { it == '?' }) { if (it % 2 == 0) scope.entryTimestamp else scope.exitTimestamp }
                exec(sql, args)
            }
        }

        internal fun clearDatabaseTables(db: SupportSQLiteDatabase, scope: TripScope) {
            db.beginTransaction()
            try {
                runTravelWipe(scope) { sql, args ->
                    db.execSQL(sql, args)
                    // Verify the feedback links before deleting the parent alerts.
                    db.query(sql.replaceFirst("DELETE FROM", "SELECT count(*) FROM"), args).use {
                        check(it.moveToFirst() && it.getLong(0) == 0L) { "Trip row verification failed" }
                    }
                }
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        }
    }

    suspend fun wipeTravelData(scope: TripScope?): WipeResult = withContext(Dispatchers.IO) {
        if (scope == null) return@withContext WipeResult.of(0, listOf("No valid trip selected"))
        val connection = try { database.openHelper.writableDatabase } catch (e: Exception) {
            return@withContext WipeResult.of(0, listOf("Failed to open trip database: ${e.javaClass.simpleName}"))
        }
        if (!WipeInProgress.beginTrip()) return@withContext WipeResult.of(0, listOf("Another wipe is active"))
        try {
            check(withTimeoutOrNull(5000) {
                while (WipeInProgress.activeOperations > 0) delay(25)
                true
            } == true) { "Writers still active" }
            caches.clear()
            clearDatabaseTables(connection, scope)
            var truncated = false
            for (attempt in 1..4) {
                truncated = connection.query("PRAGMA wal_checkpoint(TRUNCATE)").use {
                    it.moveToFirst() && it.getInt(0) == 0 && it.getInt(1) <= 0
                }
                if (truncated) break
                delay(100)
            }
            check(truncated) { "Trip deleted but WAL checkpoint busy. Retry verification." }
            caches.clear()
            val errors = mutableListOf<String>()
            val deleter = SecureDeleter(errors, passes = 0)
            var deleted = 0
            for (file in listOf(File(context.cacheDir, "logs"), File(context.cacheDir, "exports"), File(context.filesDir, "travel_exports"), File(context.filesDir, "travel"))) {
                if (file.exists()) deleted += deleter.deleteDirectory(file)
            }
            WipeResult.of(deleted, errors)
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) { WipeResult.of(0, listOf(e.message ?: "Trip wipe failed")) }
        finally {
            WipeInProgress.endTrip()
            database.invalidationTracker.refreshVersionsAsync()
        }
    }

    /** Caller must first drain writers and close both Room owners. Cold cleanup re-verifies after process death. */
    suspend fun panicWipe(dataStores: List<DataStore<Preferences>>): WipeResult {
        check(WipeInProgress.panicActive && !database.isOpen)
        caches.clear()
        val errors = mutableListOf<String>()
        for (store in dataStores) try { store.edit { it.clear() } } catch (_: Exception) { errors.add("DataStore clear failed") }
        val result = PendingPanicWipe.clean(context, cold = false)
        return WipeResult.of(result.filesDeleted, errors + result.errors)
    }
}

/** Contains no account, trip, location or time. Survives any interrupted cleanup. */
object PendingPanicWipe {
    private fun marker(context: Context) = File(context.noBackupFilesDir, "pending_panic_wipe")

    fun pending(context: Context) = marker(context).exists()

    fun mark(context: Context) {
        val flag = marker(context)
        flag.outputStream().use { it.write(1); it.fd.sync() }
        java.nio.channels.FileChannel.open(context.noBackupFilesDir.toPath(), java.nio.file.StandardOpenOption.READ).use {
            it.force(true)
        }
    }

    fun recover(context: Context) {
        val flag = marker(context)
        if (!flag.exists()) return
        val result = clean(context, cold = true)
        check(result.success) { "Panic cleanup incomplete. App storage remains locked." }
        com.bp22intel.edgesentinel.service.MonitoringService.markPanicWipeSuppression(context)
        check(flag.delete()) { "Cannot finalize panic cleanup" }
    }

    private fun tileRoots(context: Context): Set<File> {
        val roots = (listOfNotNull(context.filesDir, context.cacheDir, context.getExternalFilesDir(null)) +
            context.getExternalFilesDirs(null).filterNotNull()).map { it.canonicalFile }
        val defaults = roots.map { File(it, "osmdroid") }
        val configured = context.getSharedPreferences("osmdroid", Context.MODE_PRIVATE).all.values
            .filterIsInstance<String>().filter { it.startsWith("/") }.map { File(it).canonicalFile }
        return (defaults + configured).filter { file ->
            val canonical = file.canonicalFile
            roots.any { root -> canonical.path.startsWith(root.path + File.separator) } &&
                (canonical.name == "osmdroid" || canonical.name == "tiles")
        }.toSet()
    }

    internal fun clean(context: Context, cold: Boolean): WipeResult {
        check(marker(context).exists())
        val errors = mutableListOf<String>()
        val tiles = try { tileRoots(context) } catch (_: Exception) {
            errors.add("Tile storage inaccessible"); emptySet()
        }
        try { SqlCipherKeyManager.destroy(context) } catch (_: Exception) { errors.add("Database key retirement failed") }
        val targets = linkedSetOf<File>()
        val db = context.getDatabasePath("edge_sentinel.db")
        val names = listOf("edge_sentinel.db", "edge_sentinel_database", "edge_sentinel_towers.db")
        db.parentFile?.listFiles()?.filterTo(targets) { f -> names.any { f.name.startsWith(it) } }
        for (name in names) for (suffix in listOf("", "-wal", "-shm", "-journal", ".encrypted", ".cutover")) {
            targets.add(context.getDatabasePath(name + suffix))
        }
        // Map writers and preference writers are guaranteed gone only on the cold pass.
        if (cold) {
            targets.addAll(tiles)
            targets.add(File(context.applicationInfo.dataDir, "shared_prefs"))
            listOf(context.filesDir, context.cacheDir).plus(context.externalCacheDirs.filterNotNull()).forEach { root ->
                root.listFiles()?.let { targets.addAll(it) }
            }
        }
        // Flash storage has no reliable in-place overwrite guarantee. Destroy keys and verify unlink.
        var deleted = 0
        fun remove(file: File) {
            if (java.nio.file.Files.isSymbolicLink(file.toPath())) {
                if (!file.delete()) errors.add("Cannot remove storage link")
                return
            }
            if (!file.exists()) return
            if (file.isDirectory) file.listFiles()?.forEach(::remove)
            if (!file.delete() || file.exists()) errors.add("Storage artifact remains: ${file.name}") else deleted++
        }
        targets.forEach(::remove)
        return WipeResult.of(deleted, errors)
    }
}
