package com.bp22intel.edgesentinel.service

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.hilt.work.HiltWorker
import androidx.work.*
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.EdgeSentinelDatabase
import com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import java.io.File
import java.util.concurrent.TimeUnit
import javax.inject.Inject

class RetentionMaintenance @Inject constructor(
    @ApplicationContext private val context: Context,
    private val settings: DataStore<Preferences>,
    private val database: EdgeSentinelDatabase,
    private val positions: TowerPositionTracker
) {
    companion object {
        internal suspend fun pruneAlerts(settings: DataStore<Preferences>, now: Long, prune: suspend (Long) -> Int) {
            // Missing key means default. A read error must not masquerade as a missing key.
            val days = settings.data.first()[intPreferencesKey("alert_retention_days")]
            val cutoff = alertCutoff(now, days)
            while (prune(cutoff) > 0) yield()
        }

        internal fun alertCutoff(now: Long, days: Int?): Long {
            val policy = days ?: 7
            require(policy in setOf(7, 14, 30))
            return now - TimeUnit.DAYS.toMillis(policy.toLong())
        }
    }

    suspend fun run(): Boolean = withContext(Dispatchers.IO) {
        try {
            val now = System.currentTimeMillis()
            val sensorCutoff = now - TimeUnit.DAYS.toMillis(7)
            WipeInProgress.access {
                pruneAlerts(settings, now, database.alertDao()::pruneBatch)
                while (database.scanDao().pruneBatch(sensorCutoff) > 0) yield()
                while (database.bleDeviceDao().pruneBatch(sensorCutoff) > 0) yield()
                positions.pruneStaleData()
                for (dir in listOf(File(context.cacheDir, "logs"), File(context.cacheDir, "exports"), File(context.filesDir, "travel_exports"))) {
                    dir.listFiles()?.filter { it.isFile && it.lastModified() < now - TimeUnit.DAYS.toMillis(1) }
                        ?.forEach { check(it.delete() || !it.exists()) }
                }
            }
            true
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { false }
    }
}

@HiltWorker
class RetentionMaintenanceWorker @AssistedInject constructor(
    @Assisted context: Context, @Assisted params: WorkerParameters,
    private val maintenance: RetentionMaintenance
) : CoroutineWorker(context, params) {
    override suspend fun doWork() = if (maintenance.run()) Result.success() else Result.retry()

    companion object {
        fun enqueue(context: Context) {
            WorkManager.getInstance(context).enqueueUniquePeriodicWork("edge_sentinel_retention",
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<RetentionMaintenanceWorker>(24, TimeUnit.HOURS).build())
        }
    }
}
