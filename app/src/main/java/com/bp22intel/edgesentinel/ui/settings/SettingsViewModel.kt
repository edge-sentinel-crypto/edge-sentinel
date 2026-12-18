/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.settings

import com.bp22intel.edgesentinel.service.*
import com.bp22intel.edgesentinel.ui.map.OfflineMbtilesManager
import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.BuildConfig
import com.bp22intel.edgesentinel.domain.model.DetectionSensitivity
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    val monitoring: MonitoringPolicy,
    val timeline: DiagnosticTimeline,
    private val mesh: com.bp22intel.edgesentinel.mesh.MeshSessionController,
    private val dataStore: DataStore<Preferences>,
    @ApplicationContext private val context: Context
) : ViewModel() {

    companion object {
        private val KEY_DETECTION_SENSITIVITY = stringPreferencesKey("detection_sensitivity")
        private val KEY_NOTIFICATION_SOUND = booleanPreferencesKey("notification_sound")
        private val KEY_NOTIFICATION_VIBRATION = booleanPreferencesKey("notification_vibration")
        private val KEY_ADVANCED_MODE = booleanPreferencesKey("advanced_mode")
        private val KEY_ALERT_RETENTION_DAYS = intPreferencesKey("alert_retention_days")
        private val KEY_COOPERATIVE_LOCALIZATION = booleanPreferencesKey("cooperative_localization_enabled")
    }

    val isMonitoringEnabled = monitoring.enabled.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), true)
    val message = MutableStateFlow<String?>(null)
    fun importTiles(uri: android.net.Uri) {
        viewModelScope.launch {
            message.value = "Checking raster archive..."
            try { OfflineMbtilesManager.install(context, uri); message.value = "Offline map installed." }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { message.value = "Map import failed. Check storage, bounds and raster MBTiles format." }
        }
    }

    val detectionSensitivity: StateFlow<DetectionSensitivity> = dataStore.data
        .map { prefs ->
            val name = prefs[KEY_DETECTION_SENSITIVITY] ?: DetectionSensitivity.MEDIUM.name
            try {
                DetectionSensitivity.valueOf(name)
            } catch (_: Exception) {
                DetectionSensitivity.MEDIUM
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), DetectionSensitivity.MEDIUM)

    val notificationSound: StateFlow<Boolean> = dataStore.data
        .map { prefs -> prefs[KEY_NOTIFICATION_SOUND] ?: true }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), true)

    val notificationVibration: StateFlow<Boolean> = dataStore.data
        .map { prefs -> prefs[KEY_NOTIFICATION_VIBRATION] ?: true }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), true)

    val isAdvancedMode: StateFlow<Boolean> = dataStore.data
        .map { prefs -> prefs[KEY_ADVANCED_MODE] ?: false }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), false)

    val alertRetentionDays: StateFlow<Int> = dataStore.data
        .map { prefs -> prefs[KEY_ALERT_RETENTION_DAYS] ?: 7 }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 7)

    val isCooperativeLocalization: StateFlow<Boolean> = dataStore.data
        .map { prefs -> prefs[KEY_COOPERATIVE_LOCALIZATION] ?: false }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), false)

    private val _isRooted = MutableStateFlow(false)
    val isRooted: StateFlow<Boolean> = _isRooted.asStateFlow()

    init {
        viewModelScope.launch {
            _isRooted.value = withContext(Dispatchers.IO) { checkRootAccess() }
        }
    }

    fun setMonitoringEnabled(enabled: Boolean) { monitoring.set(enabled) }

    fun setDetectionSensitivity(sensitivity: DetectionSensitivity) {
        viewModelScope.launch {
            dataStore.edit { prefs -> prefs[KEY_DETECTION_SENSITIVITY] = sensitivity.name }
        }
    }

    fun setNotificationSound(enabled: Boolean) {
        viewModelScope.launch {
            dataStore.edit { prefs -> prefs[KEY_NOTIFICATION_SOUND] = enabled }
        }
    }

    fun setNotificationVibration(enabled: Boolean) {
        viewModelScope.launch {
            dataStore.edit { prefs -> prefs[KEY_NOTIFICATION_VIBRATION] = enabled }
        }
    }

    fun setAdvancedMode(enabled: Boolean) {
        if (!_isRooted.value) return
        viewModelScope.launch {
            dataStore.edit { prefs -> prefs[KEY_ADVANCED_MODE] = enabled }
        }
    }

    fun setAlertRetentionDays(days: Int) {
        viewModelScope.launch {
            dataStore.edit { prefs -> prefs[KEY_ALERT_RETENTION_DAYS] = days }
        }
    }

    fun setCooperativeLocalization(enabled: Boolean) {
        if (!enabled) mesh.stop()
        viewModelScope.launch {
            dataStore.edit { prefs -> prefs[KEY_COOPERATIVE_LOCALIZATION] = enabled }
        }
    }

    fun exportLogs(context: Context, preview: String) {
        viewModelScope.launch {
            try {
                val uri = withContext(Dispatchers.IO) {
                    val logDir = File(context.cacheDir, "logs")
                    logDir.mkdirs()
                    val logFile = File(logDir, "edge_sentinel_log_${System.currentTimeMillis()}.txt")
                    logFile.writeText(preview)
                    check(logFile.readText() == preview)
                    FileProvider.getUriForFile(
                        context,
                        "${context.packageName}.fileprovider",
                        logFile
                    )
                }

                val shareIntent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(shareIntent, "Export Logs"))
                message.value = "Opened the share chooser. Delivery is not confirmed."
            } catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { message.value = "Could not write or share diagnostic events." }
        }
    }

    fun checkRootAccess(): Boolean {
        return try {
            val paths = arrayOf(
                "/system/app/Superuser.apk",
                "/sbin/su",
                "/system/bin/su",
                "/system/xbin/su",
                "/data/local/xbin/su",
                "/data/local/bin/su",
                "/system/sd/xbin/su",
                "/system/bin/failsafe/su",
                "/data/local/su"
            )
            paths.any { File(it).exists() }
        } catch (_: Exception) {
            false
        }
    }
}
