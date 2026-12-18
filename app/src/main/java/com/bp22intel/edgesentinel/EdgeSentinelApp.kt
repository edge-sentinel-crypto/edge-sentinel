/*
 * Edge Sentinel - Cellular Threat Detection for Android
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
import com.bp22intel.edgesentinel.detection.tower.TowerDatabaseManager
import com.bp22intel.edgesentinel.notification.NotificationChannels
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

    @Inject lateinit var maintenance: com.bp22intel.edgesentinel.service.RetentionMaintenance

    @Inject lateinit var monitoring: com.bp22intel.edgesentinel.service.MonitoringPolicy
    @Inject lateinit var live: com.bp22intel.edgesentinel.service.LiveStatus
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(workerFactory)
            .build()

    override fun onCreate() {
        // Hilt injects the application in super.onCreate(). Recover before any DAO can open.
        com.bp22intel.edgesentinel.travel.PendingPanicWipe.recover(this)
        com.bp22intel.edgesentinel.service.FieldPolicy.load(this)
        com.bp22intel.edgesentinel.ui.map.OfflineMbtilesManager.load(this)
        super.onCreate()
        NotificationChannels.createAll(this)

        // Enqueue periodic backup scan worker (runs only if foreground service is dead)
        // N4: not after a panic wipe (auto-start disabled until Settings re-enables it).
        // D1: the post-wipe suppression applies to this launch only.
        com.bp22intel.edgesentinel.service.MonitoringService.consumePanicSuppression(this)
        live.observe()
        monitoring.reconcile(visible = false)
        appScope.launch {
            try {
                towerDatabaseManager.autoImportBundledData()
            } catch (e: Exception) {
                android.util.Log.e("EdgeSentinelApp", "Tower auto-import failed", e)
            }
        }

        com.bp22intel.edgesentinel.service.RetentionMaintenanceWorker.enqueue(this)
        appScope.launch {
            if (!maintenance.run()) android.util.Log.w("EdgeSentinelApp", "Retention deferred")
        }
    }
}
