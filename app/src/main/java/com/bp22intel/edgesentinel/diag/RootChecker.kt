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
import java.io.File
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Detects whether the device has root (superuser) access.
 *
 * Uses multiple heuristics since no single check is definitive:
 *   1. Checks for 'su' binary in standard PATH locations
 *   2. Checks Android build tags for "test-keys"
 *   3. Requires a successful, time-limited 'su' invocation for access
 *
 * Results are cached after first check since root status rarely changes
 * during a single app session.
 */
@Singleton
class RootChecker @Inject constructor() {

    companion object {
        private const val TAG = "RootChecker"
        private const val SU_TIMEOUT_MS = 1_500L

        /** Common paths where su binary may be installed */
        private val SU_PATHS = arrayOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/su/bin/su",
            "/system/app/Superuser.apk",
        )

    }

    /** Cached root status: null = not checked, true/false = result */
    @Volatile
    private var cachedResult: Boolean? = null

    /**
     * Whether the device is rooted.
     *
     * The first call runs a bounded approval check; subsequent calls
     * return the cached result.
     */
    val isRooted: Boolean
        get() {
            cachedResult?.let { return it }
            val result = checkRoot()
            cachedResult = result
            return result
        }

    /** Clears the cached root check result, forcing a re-check on next access. */
    fun clearCache() {
        cachedResult = null
    }

    /**
     * Returns a human-readable summary of root detection findings.
     * Useful for diagnostics/settings UI.
     */
    fun getDetailedStatus(): Map<String, Boolean> = buildMap {
        put("su_binary_found", checkSuBinaryExists())
        put("su_executable", checkSuExecutable())
        put("test_keys", checkBuildTags())
        put("diag_device", File("/dev/diag").exists())
    }

    private fun checkRoot(): Boolean {
        // File and build hints are diagnostic only, not approval after a denial or timeout.
        return checkSuExecutable()
    }

    /** Checks if the 'su' binary exists in any standard location. */
    private fun checkSuBinaryExists(): Boolean {
        for (path in SU_PATHS) {
            if (File(path).exists()) {
                Log.d(TAG, "Found su binary at $path")
                return true
            }
        }

        // Also check PATH environment variable
        val path = System.getenv("PATH") ?: return false
        for (dir in path.split(":")) {
            val su = File(dir, "su")
            if (su.exists()) {
                Log.d(TAG, "Found su binary in PATH at ${su.absolutePath}")
                return true
            }
        }

        return false
    }

    /** Checks Android build tags for "test-keys" (indicates non-release build). */
    private fun checkBuildTags(): Boolean {
        val tags = android.os.Build.TAGS ?: return false
        return tags.contains("test-keys")
    }

    /**
     * Attempts to execute 'su' to verify actual root shell access.
     * This is the most reliable check but may trigger a superuser prompt.
     */
    private fun checkSuExecutable(): Boolean {
        return try {
            val process = ProcessBuilder("su", "-c", "id").start()
            awaitProbe(process, SU_TIMEOUT_MS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } catch (e: Exception) {
            Log.d(TAG, "su execution failed: ${e.message}")
            false
        }
    }

    internal fun awaitProbe(process: Process, timeoutMs: Long): Boolean {
        try {
            return process.waitFor(timeoutMs, TimeUnit.MILLISECONDS) && process.exitValue() == 0
        } finally {
            if (process.isAlive) runCatching { process.destroyForcibly() }
            runCatching { process.outputStream.close() }
            runCatching { process.inputStream.close() }
            runCatching { process.errorStream.close() }
        }
    }
}
