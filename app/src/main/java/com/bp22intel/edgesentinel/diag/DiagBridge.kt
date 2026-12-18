/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.diag

import android.util.Log
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Kotlin JNI bridge to the native DIAG helper library.
 *
 * Provides a safe Kotlin API over the native C functions that interface with
 * the Qualcomm DIAG port (/dev/diag). All operations check for root access
 * and device availability before attempting native calls.
 *
 * [readBatch] owns an entire scan. The worker and foreground service can overlap,
 * but cannot close each other's device or prompt for root on the main thread.
 * Missing library, device or root access makes the batch unavailable.
 */
@Singleton
class DiagBridge @Inject constructor(
    private val rootChecker: RootChecker,
    private val settings: DataStore<Preferences>,
) {

    private val session = Mutex()

    companion object {
        private val ADVANCED_MODE = booleanPreferencesKey("advanced_mode")
        private const val TAG = "DiagBridge"
        private var libraryLoaded = false

        init {
            try {
                System.loadLibrary("diag-helper")
                libraryLoaded = true
                Log.i(TAG, "Native diag-helper library loaded")
            } catch (e: UnsatisfiedLinkError) {
                Log.w(TAG, "Failed to load diag-helper library: ${e.message}")
                libraryLoaded = false
            }
        }
    }

    /** The root probe is opt-in. Release the descriptor even on scan cancellation. */
    suspend fun readBatch(): ByteArray? = withContext(Dispatchers.IO) {
        session.withLock {
            if (!libraryLoaded || !nativeCheckDiagDevice()) return@withLock null
            if (settings.data.first()[ADVANCED_MODE] != true) return@withLock null
            if (!runInterruptible { rootChecker.isRooted }) return@withLock null
            ensureActive()
            if (nativeOpenDiag() < 0) return@withLock null
            try {
                ensureActive()
                // Empty for an idle device, null on close or error.
                nativeReadDiag()
            } finally {
                close()
            }
        }
    }

    /** Whether a DIAG session is currently open. */
    val isOpen: Boolean
        get() = libraryLoaded && nativeIsOpen()

    /**
     * Closes the DIAG device. Safe to call even if not open.
     */
    fun close() {
        if (libraryLoaded) {
            nativeCloseDiag()
            Log.i(TAG, "close: DIAG device closed")
        }
    }

    /**
     * Writes a command to the DIAG device (e.g., log mask configuration).
     *
     * @param data the command bytes to send
     * @return number of bytes written, or a negative error code
     */
    fun write(data: ByteArray): Int {
        if (!libraryLoaded || !nativeIsOpen()) return -1
        return nativeWriteDiag(data)
    }

    /* -- Native method declarations (implemented in diag-helper.c) -- */

    private external fun nativeCheckDiagDevice(): Boolean
    private external fun nativeOpenDiag(): Int
    private external fun nativeCloseDiag()
    private external fun nativeReadDiag(): ByteArray?
    private external fun nativeWriteDiag(data: ByteArray): Int
    private external fun nativeIsOpen(): Boolean
}
