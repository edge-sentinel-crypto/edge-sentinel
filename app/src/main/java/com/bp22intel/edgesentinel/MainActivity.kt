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

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import com.bp22intel.edgesentinel.service.MonitoringService
import com.bp22intel.edgesentinel.ui.navigation.EdgeSentinelNavHost
import com.bp22intel.edgesentinel.ui.theme.EdgeSentinelTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    private var pendingAlertId by mutableStateOf<Long?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()

        // Auto-start monitoring if permissions are already granted
        val hasLocation = ContextCompat.checkSelfPermission(
            this, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        if (hasLocation && !MonitoringService.isRunning.value &&
            !MonitoringService.isAutoStartDisabled(this)
        ) {
            MonitoringService.start(this)
        }

        // Check if launched from a notification deep link
        pendingAlertId = parseAlertIdFromIntent(intent)

        setContent {
            EdgeSentinelTheme {
                EdgeSentinelNavHost(
                    pendingAlertId = pendingAlertId,
                    onDeepLinkConsumed = { pendingAlertId = null }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        parseAlertIdFromIntent(intent)?.let { alertId ->
            pendingAlertId = alertId
        }
    }

    private fun parseAlertIdFromIntent(intent: Intent?): Long? {
        val uri = intent?.data ?: return null
        // Expected: edgesentinel://alert_detail/{alertId}
        if (uri.scheme == "edgesentinel" && uri.host == "alert_detail") {
            return uri.lastPathSegment?.toLongOrNull()
        }
        return null
    }
}
