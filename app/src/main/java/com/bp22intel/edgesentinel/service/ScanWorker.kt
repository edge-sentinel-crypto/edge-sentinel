/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.service

import android.content.Context
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.bp22intel.edgesentinel.analysis.FalsePositiveFilter
import com.bp22intel.edgesentinel.analysis.SuppressionAction
import com.bp22intel.edgesentinel.data.sensor.CellInfoCollector
import com.bp22intel.edgesentinel.detection.engine.ThreatDetectionEngine
import com.bp22intel.edgesentinel.domain.model.Alert
import com.bp22intel.edgesentinel.domain.model.ScanResult
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import com.bp22intel.edgesentinel.domain.repository.CellRepository
import com.bp22intel.edgesentinel.domain.repository.ScanRepository
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import com.bp22intel.edgesentinel.sensor.MotionDetector
import com.bp22intel.edgesentinel.sensor.MotionState
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import kotlinx.coroutines.flow.first
import org.json.JSONObject
import java.util.concurrent.TimeUnit

@HiltWorker
class ScanWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted workerParams: WorkerParameters,
    private val policy: MonitoringPolicy,
    private val timeline: DiagnosticTimeline,
    private val runner: ScanRunner
) : CoroutineWorker(appContext, workerParams) {

    companion object {
        private const val UNIQUE_WORK_NAME = "edge_sentinel_periodic_scan"
        private const val SCAN_INTERVAL_MINUTES = 15L

        fun enqueue(context: Context) {
            val request = PeriodicWorkRequestBuilder<ScanWorker>(
                SCAN_INTERVAL_MINUTES, TimeUnit.MINUTES
            ).build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(UNIQUE_WORK_NAME)
        }

        /**
         * N3: cancels the unique work, waits for WorkManager to record the
         * cancel, then waits until no instance is RUNNING (bounded by [timeoutMs]).
         * Returns false on timeout; the caller must record it.
         * Blocking; call from Dispatchers.IO.
         */
        fun cancelAndAwait(context: Context, timeoutMs: Long): Boolean {
            val wm = WorkManager.getInstance(context)
            val deadline = System.currentTimeMillis() + timeoutMs
            wm.cancelUniqueWork(UNIQUE_WORK_NAME).result.get(timeoutMs, TimeUnit.MILLISECONDS)
            while (System.currentTimeMillis() < deadline) {
                val infos = wm.getWorkInfosForUniqueWork(UNIQUE_WORK_NAME)
                    .get(timeoutMs, TimeUnit.MILLISECONDS)
                if (infos.none { it.state == androidx.work.WorkInfo.State.RUNNING }) return true
                Thread.sleep(100)
            }
            return false
        }
    }

    override suspend fun doWork(): Result {
        if (!policy.allowed() || MonitoringService.isRunning.value || !policy.permitted()) {
            timeline.record(Diagnostic.WORKER_SKIPPED)
            return Result.success()
        }
        return try {
            if (runner.run(worker = true) == null && policy.allowed() && !MonitoringService.isRunning.value)
                Result.retry() else Result.success()
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (_: Exception) { Result.retry() }
    }
}
