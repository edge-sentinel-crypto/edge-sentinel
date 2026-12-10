/*
 * Edge Sentinel — Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel

import android.app.Application
import androidx.hilt.work.HiltWorkerFactory
import androidx.work.Configuration
import com.bp22intel.edgesentinel.data.local.dao.AlertDao
import com.bp22intel.edgesentinel.data.local.dao.ScanDao
import com.bp22intel.edgesentinel.detection.bluetooth.BleDeviceTracker
import com.bp22intel.edgesentinel.detection.tower.TowerDatabaseManager
import com.bp22intel.edgesentinel.notification.NotificationChannels
import com.bp22intel.edgesentinel.service.ScanWorker
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltAndroidApp
class EdgeSentinelApp : Application(), Configuration.Provider {

    @Inject
    lateinit var workerFactory: HiltWorkerFactory

    @Inject
    lateinit var towerDatabaseManager: TowerDatabaseManager

    @Inject
    lateinit var alertDao: AlertDao

    @Inject
    lateinit var scanDao: ScanDao

    @Inject
    lateinit var bleDeviceTracker: BleDeviceTracker

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    companion object {
        /** Default alert retention: 7 days in milliseconds. */
        const val DEFAULT_RETENTION_DAYS = 7
    }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(workerFactory)
            .build()

    override fun onCreate() {
        super.onCreate()
        NotificationChannels.createAll(this)

        // Enqueue periodic backup scan worker (runs only if foreground service is dead)
        // N4: not after a panic wipe (auto-start disabled until Settings re-enables it).
        // D1: the post-wipe suppression applies to this launch only.
        com.bp22intel.edgesentinel.service.MonitoringService.consumePanicSuppression(this)
        if (!com.bp22intel.edgesentinel.service.MonitoringService.isAutoStartDisabled(this)) {
            ScanWorker.enqueue(this)
        }

        // Auto-import bundled US tower database on first launch
        appScope.launch {
            try {
                towerDatabaseManager.autoImportBundledData()
            } catch (e: Exception) {
                android.util.Log.e("EdgeSentinelApp", "Tower auto-import failed", e)
            }
        }

        // Clean up old alerts, scan history, and stale BLE devices based on retention policy
        appScope.launch {
            try {
                val retentionMs = DEFAULT_RETENTION_DAYS.toLong() * 24 * 60 * 60 * 1000
                val cutoff = System.currentTimeMillis() - retentionMs
                alertDao.deleteBefore(cutoff)
                scanDao.deleteBefore(cutoff)
                bleDeviceTracker.pruneOldDevices(retentionMs)
                android.util.Log.d(
                    "EdgeSentinelApp",
                    "Retention cleanup: removed alerts, scans, and BLE devices older than $DEFAULT_RETENTION_DAYS days"
                )
            } catch (e: Exception) {
                android.util.Log.e("EdgeSentinelApp", "Retention cleanup failed", e)
            }
        }
    }
}
