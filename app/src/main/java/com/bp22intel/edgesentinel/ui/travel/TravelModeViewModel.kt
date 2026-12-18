/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.travel

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import androidx.core.content.FileProvider
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.local.EdgeSentinelDatabase
import com.bp22intel.edgesentinel.domain.model.DetectionSensitivity
import com.bp22intel.edgesentinel.service.MonitoringService
import com.bp22intel.edgesentinel.service.ScanWorker
import com.bp22intel.edgesentinel.travel.DataWipeManager
import com.bp22intel.edgesentinel.travel.DefaultProcessRestarter
import com.bp22intel.edgesentinel.travel.LeftoverDatabaseCheck
import com.bp22intel.edgesentinel.travel.PanicWipeSequence
import com.bp22intel.edgesentinel.travel.ProcessRestarter
import com.bp22intel.edgesentinel.travel.WipeResult
import com.bp22intel.edgesentinel.travel.TravelAdvisor
import com.bp22intel.edgesentinel.travel.TravelExporter
import com.bp22intel.edgesentinel.travel.TravelMode
import com.bp22intel.edgesentinel.travel.TravelModeState
import com.bp22intel.edgesentinel.travel.ExportResult
import com.bp22intel.edgesentinel.travel.WipeCacheRegistry
import com.bp22intel.edgesentinel.travel.PendingPanicWipe
import com.bp22intel.edgesentinel.data.local.KnownTowerDatabase
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject

@HiltViewModel
class TravelModeViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val dataStore: DataStore<Preferences>,
    private val database: EdgeSentinelDatabase,
    private val applicationScope: CoroutineScope,
    private val processRestarter: ProcessRestarter = DefaultProcessRestarter(context),
    private val caches: WipeCacheRegistry,
    private val towers: KnownTowerDatabase? = null
) : ViewModel() {

    companion object {
        private const val PREFS_NAME = "travel_checklist"
        private const val KEY_CHECKED_ITEMS = "checked_items"
        private val KEY_DETECTION_SENSITIVITY = stringPreferencesKey("detection_sensitivity")
        private val KEY_MONITORING_ENABLED = booleanPreferencesKey("monitoring_enabled")
        private const val STOP_TIMEOUT_MS = 5_000L
        internal var wipeErrorDisplayMs = 4_000L
        private val wipeActive = AtomicBoolean(false)

        internal fun resetWipeActiveForTests() {
            wipeActive.set(false)
        }
    }

    private val travelMode = TravelMode(context)
    private val checklistPrefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    val travelState: StateFlow<TravelModeState> = travelMode.state
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), TravelModeState())

    private val _checkedItems = MutableStateFlow<Set<String>>(emptySet())
    val checkedItems: StateFlow<Set<String>> = _checkedItems.asStateFlow()

    private val _isWiping = MutableStateFlow(false)
    val isWiping: StateFlow<Boolean> = _isWiping.asStateFlow()

    private val _isExporting = MutableStateFlow(false)
    val isExporting: StateFlow<Boolean> = _isExporting.asStateFlow()

    init {
        viewModelScope.launch {
            _checkedItems.value = withContext(Dispatchers.IO) {
                checklistPrefs.getStringSet(KEY_CHECKED_ITEMS, emptySet())?.toSet() ?: emptySet()
            }
            travelMode.initialize()
            while (true) {
                delay(60_000)
                if (travelMode.state.value.state != com.bp22intel.edgesentinel.travel.TravelState.INACTIVE) travelMode.updateState()
            }
        }
    }

    fun toggleChecklistItem(itemId: String, checked: Boolean) {
        val updated = if (checked) {
            _checkedItems.value + itemId
        } else {
            _checkedItems.value - itemId
        }
        _checkedItems.value = updated
        checklistPrefs.edit().putStringSet(KEY_CHECKED_ITEMS, updated).apply()
    }

    fun refresh() { viewModelScope.launch { if (!_isWiping.value) travelMode.updateState() } }

    fun activate() {
        if (!_isWiping.value) viewModelScope.launch { travelMode.activate() }
    }

    fun deactivate() {
        if (!_isWiping.value) viewModelScope.launch { travelMode.confirmExit() }
    }

    private val _exportError = MutableStateFlow<String?>(null)
    /** Export error shown in the UI; null when there is none. */
    val exportError: StateFlow<String?> = _exportError.asStateFlow()

    fun clearExportError() {
        _exportError.value = null
    }

    val verified = MutableStateFlow<ExportResult.Success?>(null)

    fun exportData(passphrase: String) {
        if (_isExporting.value || _isWiping.value) return
        // F5: never write plaintext. A blank passphrase is rejected.
        if (passphrase.isBlank()) {
            _exportError.value = "Export cancelled: a passphrase is required. " +
                "Travel data is only exported encrypted."
            return
        }
        _isExporting.value = true
        viewModelScope.launch {
            try {
                val exporter = TravelExporter(context, database)
                when (val result = exporter.exportEncrypted(passphrase, includeAllHistory = false)) {
                    is ExportResult.Failure -> _exportError.value = "Export failed: ${result.reason}"
                    is ExportResult.Success -> verified.value = result
                }
            } catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (e: Exception) { _exportError.value = "Export failed: ${e.message ?: e.javaClass.simpleName}" }
            finally { _isExporting.value = false }
        }
    }

    fun shareVerified() {
        val result = verified.value ?: return
        try {
            val intent = TravelExporter(context, database).createShareIntent(result.uri, encrypted = true)
            context.startActivity(Intent.createChooser(intent, "Export Travel Report").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            verified.value = null
        } catch (_: Exception) { _exportError.value = "Could not open the share chooser." }
    }

    private val _wipeError = MutableStateFlow<String?>(null)
    /** Wipe error shown in the UI; null when there is none. */
    val wipeError: StateFlow<String?> = _wipeError.asStateFlow()

    /** Called when the user dismisses the wipe-error dialog. */
    fun acknowledgeWipeError() {
        _wipeError.value = null
        // Defect 3: after a panic wipe the process restarts on its own; the
        // dismiss action only restarts sooner. It never touches the database.
        if (WipeInProgress.panicActive) {
            WipeInProgress.restoreHandlerBeforeRestart()
            processRestarter.restartProcess()
        }
    }

    fun wipeTravelData() {
        if (_isWiping.value || _isExporting.value) return
        _isWiping.value = true
        viewModelScope.launch {
            try {
                verified.value = null
                travelMode.confirmExit()
                val scope = TravelMode.selectedTrip(context)
                val result = DataWipeManager(context, database, caches).wipeTravelData(scope)
                if (!result.success) {
                    // NF4: report the failure; keep travel mode so the user can retry.
                    _wipeError.value = "Travel data wipe failed. Some data may remain.\n" +
                        result.errors.joinToString("\n")
                    return@launch
                }
                // Clear travel checklist
                _checkedItems.value = emptySet()
                withContext(Dispatchers.IO) {
                    checklistPrefs.edit().remove(KEY_CHECKED_ITEMS).apply()
                }
                travelMode.forget(requireNotNull(scope))
            } catch (e: Exception) {
                _wipeError.value = "Travel data wipe failed: ${e.message}"
            } finally {
                _isWiping.value = false
            }
        }
    }

    fun panicWipe() {
        if (WipeInProgress.isActive || !wipeActive.compareAndSet(false, true)) {
            try {
                android.util.Log.w("TravelModeViewModel", "Panic wipe already in progress, ignoring duplicate call")
            } catch (_: Throwable) {}
            return
        }
        _isWiping.value = true
        applicationScope.launch {
            // Defect 1/3: block every repository read/write first, inside the application-scoped job.
            if (!WipeInProgress.claimPanic()) {
                wipeActive.set(false)
                _isWiping.value = false
                _wipeError.value = "A wipe is already running"
                return@launch
            }
            try {
                try { PendingPanicWipe.mark(context) } catch (e: Exception) {
                    // No teardown has started. Without a durable recovery marker, do not delete.
                    _wipeError.value = "Could not persist panic recovery state. No data was deleted."
                    WipeInProgress.abort()
                    wipeActive.set(false)
                    _isWiping.value = false
                    return@launch
                }
                // N4: disable monitoring auto-start BEFORE anything else.
                MonitoringService.markPanicWipeSuppression(context)
                val preErrors = mutableListOf<String>()
                try { dataStore.edit { it[KEY_MONITORING_ENABLED] = false } } catch (e: Exception) {
                    preErrors.add("Failed to disable monitoring setting: ${e.message ?: e.javaClass.simpleName}")
                }
                try { travelMode.confirmExit() } catch (e: Exception) {
                    preErrors.add("Failed to clear travel mode: ${e.message ?: e.javaClass.simpleName}")
                }
                _checkedItems.value = emptySet()

                // Defect 1: stop results are checked. A timeout or exception is
                // recorded; the gate stays set; Room is closed only when no
                // writer is active (PanicWipeSequence).
                val sequence = PanicWipeSequence(
                    stopService = { MonitoringService.stopAndAwait(context, STOP_TIMEOUT_MS) },
                    cancelWorker = { ScanWorker.cancelAndAwait(context, STOP_TIMEOUT_MS) },
                    writersActive = {
                        MonitoringService.isRunning.value || WipeInProgress.activeOperations > 0
                    },
                    closeDatabase = { database.close(); towers?.close() },
                    wipe = { DataWipeManager(context, database, caches).panicWipe(dataStores = listOf(dataStore)) },
                    writerDrainTimeoutMs = STOP_TIMEOUT_MS
                )
                val wipe = sequence.run()
                // The settings store was cleared; keep auto-start disabled.
                MonitoringService.markPanicWipeSuppression(context)
                val result = WipeResult.of(wipe.filesDeleted, preErrors + wipe.errors)

                if (!result.success) {
                    // Defect 3: show the error, then restart anyway. WipeInProgress
                    // blocks all repository access until the process ends.
                    _wipeError.value = "Panic wipe did not complete. Some data may remain. " +
                        "The app will restart now.\n" + result.errors.joinToString("\n")
                    delay(wipeErrorDisplayMs)
                }
                // The marker remains until verified cleanup in the next process. Never unlink
                // leftovers here if drain/close failed or a map writer is still running.
            } finally {
                if (WipeInProgress.panicActive) withContext(NonCancellable) {
                    WipeInProgress.restoreHandlerBeforeRestart()
                    processRestarter.restartProcess()
                    // Even a failed or returning restarter must leave the closed owner gated.
                }
            }
        }
    }
}
