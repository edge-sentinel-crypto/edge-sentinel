/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.detection.bluetooth

import android.Manifest
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.content.ContextCompat
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import com.bp22intel.edgesentinel.data.WipeInProgress
import com.bp22intel.edgesentinel.data.WipeInProgressException
import com.bp22intel.edgesentinel.sensor.*
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Uses BluetoothLeScanner to passively scan for BLE devices.
 *
 * Detects:
 * - Persistent followers: BLE devices appearing at multiple distinct locations
 * - AirTag/SmartTag/Tile: known tracker advertising patterns
 * - Anomalous BLE beacons: rotating MACs with consistent advertising data
 * - BLE environment anomalies: sudden appearance of many new devices
 *
 * Scan strategy: 10 seconds active scanning, profile-dependent pause.
 */
@Singleton
class BleTrackingDetector @Inject constructor(
    @ApplicationContext private val context: Context,
    private val deviceTracker: BleDeviceTracker,
    private val alertManager: BleAlertManager,
    private val trackerIdentifier: BleTrackerIdentifier
) {

    companion object {
        private const val TAG = "BleTrackingDetector"

        /** Active scan duration in milliseconds. */
        private const val SCAN_DURATION_MS = 10_000L

        /** Prune devices older than 24 hours. */
        private const val DEVICE_MAX_AGE_MS = 24 * 60 * 60 * 1000L
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    @Volatile var coverage = SensorCoverageState(SensorSource.BLE, Coverage.DISABLED)
        private set
    private var scanJob: Job? = null
    private var scanner: BluetoothLeScanner? = null

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    private val _nearbyDeviceCount = MutableStateFlow(0)
    val nearbyDeviceCount: StateFlow<Int> = _nearbyDeviceCount.asStateFlow()

    private val _lastScanResults = MutableStateFlow<List<ScanResult>>(emptyList())
    val lastScanResults: StateFlow<List<ScanResult>> = _lastScanResults.asStateFlow()

    private val currentScanBatch = mutableListOf<ScanResult>()

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            synchronized(currentScanBatch) {
                // Deduplicate by address within a scan window
                currentScanBatch.removeAll { it.device.address == result.device.address }
                if (currentScanBatch.size < 512) currentScanBatch.add(result)
                _nearbyDeviceCount.value = currentScanBatch.size
            }
        }

        override fun onBatchScanResults(results: List<ScanResult>) {
            synchronized(currentScanBatch) {
                for (result in results) {
                    currentScanBatch.removeAll { it.device.address == result.device.address }
                    if (currentScanBatch.size < 512) currentScanBatch.add(result)
                }
                _nearbyDeviceCount.value = currentScanBatch.size
            }
        }

        override fun onScanFailed(errorCode: Int) {
            coverage = SensorCoverageState(SensorSource.BLE, Coverage.UNAVAILABLE, "scan failed: $errorCode")
            Log.e(TAG, "BLE scan failed with error code: $errorCode")
            _isScanning.value = false
        }
    }

    /**
     * Start continuous BLE scanning with duty cycling (10s scan, adaptive pause).
     */
    fun startScanning() {
        if (scanJob?.isActive == true) {
            _statusMessage.value = "Already scanning"
            return
        }
        if (!hasRequiredPermissions()) {
            coverage = SensorCoverageState(SensorSource.BLE, Coverage.DENIED)
            Log.w(TAG, "Missing BLE scan permissions")
            _statusMessage.value = "Missing permissions: grant Nearby Devices in Settings → Apps → Edge Sentinel → Permissions"
            return
        }

        coverage = SensorCoverageState(SensorSource.BLE, Coverage.UNAVAILABLE)
        val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = bluetoothManager?.adapter
        if (adapter == null) {
            Log.w(TAG, "Bluetooth adapter not available")
            _statusMessage.value = "Bluetooth not available on this device"
            return
        }
        if (!adapter.isEnabled) {
            Log.w(TAG, "Bluetooth disabled")
            _statusMessage.value = "Bluetooth is OFF - turn it on in Settings"
            return
        }

        scanner = adapter.bluetoothLeScanner
        if (scanner == null) {
            Log.w(TAG, "BluetoothLeScanner not available")
            _statusMessage.value = "BLE scanner not available - try toggling Bluetooth off and on"
            return
        }

        _statusMessage.value = null  // Clear any error

        scanJob = scope.launch {
            while (isActive) {
                try {
                    performScanCycle()
                } catch (_: WipeInProgressException) {
                    alertManager.reset()
                    _lastScanResults.value = emptyList()
                } catch (_: SecurityException) {
                    coverage = SensorCoverageState(SensorSource.BLE, Coverage.DENIED)
                    alertManager.reset()
                }
                com.bp22intel.edgesentinel.service.FieldPolicy.waitForRadio(context, wifi = false)
            }
        }
    }

    /**
     * Stop BLE scanning.
     */
    fun stopScanning() {
        scanJob?.cancel()
        scanJob = null
        stopCurrentScan()
        synchronized(currentScanBatch) { currentScanBatch.clear() }
        _lastScanResults.value = emptyList()
        _nearbyDeviceCount.value = 0
        coverage = SensorCoverageState(SensorSource.BLE, Coverage.DISABLED)
        alertManager.reset()
        _isScanning.value = false
    }

    /**
     * Perform a single scan-evaluate cycle.
     */
    private suspend fun performScanCycle() {
        synchronized(currentScanBatch) {
            currentScanBatch.clear()
        }

        startCurrentScan()
        delay(SCAN_DURATION_MS)
        stopCurrentScan()

        // Process results
        val results: List<ScanResult>
        synchronized(currentScanBatch) {
            results = currentScanBatch.toList()
        }

        val elapsed = android.os.SystemClock.elapsedRealtimeNanos()
        val fresh = results.filter { elapsed - it.timestampNanos in 0..15_000_000_000L && it.rssi in -127..-1 }
        val now = System.currentTimeMillis()
        val captured = fresh.maxOfOrNull { it.timestampNanos }?.div(1_000_000)
        if (captured != null) coverage = SensorCoverageState(SensorSource.BLE, Coverage.ACTIVE,
            capturedAtMs = now - (elapsed / 1_000_000 - captured), receivedElapsedMs = captured)
        WipeInProgress.access {
            _lastScanResults.value = fresh
            _nearbyDeviceCount.value = fresh.size
            val location = ReceiverFix.recent(context, now)
            for (result in fresh) {
                val fix = location?.takeIf { it.usableAt(now - (elapsed - result.timestampNanos) / 1_000_000) }
                deviceTracker.recordDevice(result, fix?.latitude, fix?.longitude)
            }
            deviceTracker.pruneOldDevices(DEVICE_MAX_AGE_MS)
            val live = deviceTracker.getRecentDevices(now - 90_000L).first()
            alertManager.evaluateDevices(live)
        }
    }

    private fun startCurrentScan() {
        if (!hasRequiredPermissions()) {
            coverage = SensorCoverageState(SensorSource.BLE, Coverage.DENIED)
            return
        }

        try {
            val settings = ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
                .setReportDelay(0)
                .build()

            // No filters - we want to see all BLE advertisements for tracking detection
            scanner?.startScan(emptyList<ScanFilter>(), settings, scanCallback)
            _isScanning.value = true
        } catch (e: SecurityException) {
            coverage = SensorCoverageState(SensorSource.BLE, Coverage.DENIED)
            Log.e(TAG, "SecurityException starting BLE scan", e)
        }
    }

    private fun stopCurrentScan() {
        if (!hasRequiredPermissions()) return

        try {
            scanner?.stopScan(scanCallback)
        } catch (e: SecurityException) {
            Log.e(TAG, "SecurityException stopping BLE scan", e)
        }
    }

    private fun hasRequiredPermissions(): Boolean {
        val scanPermission = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(
                context, Manifest.permission.BLUETOOTH_SCAN
            ) == PackageManager.PERMISSION_GRANTED && ContextCompat.checkSelfPermission(
                context, Manifest.permission.BLUETOOTH_CONNECT
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }

        val locationPermission = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        return scanPermission && locationPermission
    }
}
