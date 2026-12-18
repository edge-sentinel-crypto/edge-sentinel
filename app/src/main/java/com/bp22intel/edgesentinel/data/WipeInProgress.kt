/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.data

import android.util.Log
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import java.util.concurrent.atomic.AtomicInteger

/** Thrown when database access is attempted while a panic wipe is running. */
class WipeInProgressException : IllegalStateException("Database access blocked: panic wipe in progress")

/**
 * Process-wide panic-wipe gate. When [begin] is called, every repository
 * database access is refused. [activeOperations] counts accesses that are
 * still running, so the wipe can wait until no writer is inside Room before
 * it closes the database.
 */
object WipeInProgress {
    @Volatile private var active = false
    @Volatile private var trip = false

    @Synchronized fun beginTrip(): Boolean {
        if (active) return false
        trip = true
        begin()
        return true
    }

    @Synchronized fun endTrip() {
        if (trip) { trip = false; abort() }
    }

    val panicActive get() = active && !trip

    @Synchronized fun claimPanic(): Boolean {
        if (active) return false
        begin()
        return true
    }

    // Count Room's own DAO transactions, including direct callers outside repositories.
    // An admitted transaction must be allowed to reach endTransaction during a drain.
    private val admitted = ThreadLocal<Boolean>()
    private val pool = java.util.concurrent.Executors.newFixedThreadPool(4)
    val roomExecutor = java.util.concurrent.Executor { command ->
        inFlight.incrementAndGet()
        val allowed = !active
        try {
            pool.execute {
                admitted.set(allowed)
                try { command.run() } finally { admitted.remove(); inFlight.decrementAndGet() }
            }
        } catch (e: RuntimeException) {
            inFlight.decrementAndGet()
            throw e
        }
    }


    private val inFlight = AtomicInteger(0)
    @Volatile private var previousHandler: Thread.UncaughtExceptionHandler? = null
    @Volatile private var handlerInstalled = false

    val isActive: Boolean get() = active
    val activeOperations: Int get() = inFlight.get()

    @Synchronized
    fun begin() {
        active = true
        installUncaughtHandler()
    }

    /**
     * Lifts the gate and restores the original uncaught exception handler.
     * Does not zero [inFlight] so active [access] blocks balance their own decrements.
     */
    @Synchronized
    fun abort() {
        trip = false
        active = false
        restoreUncaughtHandler()
    }

    /**
     * Restores the original uncaught exception handler before the process restarts.
     */
    @Synchronized
    fun restoreHandlerBeforeRestart() {
        restoreUncaughtHandler()
    }

    /** Throws [WipeInProgressException] when the gate is set. Used by [WipeGuardOpenHelper]. */
    fun checkNotActive() {
        if (admitted.get() == false || (active && admitted.get() != true)) throw WipeInProgressException()
    }

    /** True when [t] (or a cause) is a [WipeInProgressException]. */
    fun isWipeBlock(t: Throwable?): Boolean {
        var c = t
        var depth = 0
        while (c != null && depth < 16) {
            if (c is WipeInProgressException) return true
            c = c.cause; depth++
        }
        return false
    }

    /**
     * A direct-DAO caller that does not catch the block exception must not
     * crash the process in the middle of the wipe. While the gate is set,
     * uncaught [WipeInProgressException]s (coroutines route them here) are
     * dropped and logged with [Log.w]; every other exception goes to the previous handler.
     */
    @Synchronized
    private fun installUncaughtHandler() {
        if (handlerInstalled) return
        previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        handlerInstalled = true
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            if (active && isWipeBlock(e)) {
                try {
                    Log.w("WipeInProgress", "Suppressed uncaught wipe-block exception during active wipe", e)
                } catch (_: Throwable) {}
                return@setDefaultUncaughtExceptionHandler
            }
            previousHandler?.uncaughtException(thread, e)
        }
    }

    @Synchronized
    private fun restoreUncaughtHandler() {
        if (handlerInstalled) {
            Thread.setDefaultUncaughtExceptionHandler(previousHandler)
            previousHandler = null
            handlerInstalled = false
        }
    }

    /** Test-only reset. Restores the handler, clears the gate, and resets inFlight when idle. */
    @Synchronized
    fun resetForTests() {
        abort()
        inFlight.set(0)
    }

    /** Runs [block] as a counted database access, or throws when the gate is set. */
    suspend fun <T> access(block: suspend () -> T): T {
        // Increment first, then check, so begin() + "activeOperations == 0" can never miss a writer.
        inFlight.incrementAndGet()
        try {
            if (active) throw WipeInProgressException()
            return block()
        } finally {
            inFlight.decrementAndGet()
        }
    }

    /** Wraps a Room flow. No new collection starts while the gate is set; errors after the gate is set are dropped. */
    fun <T> guard(source: Flow<T>): Flow<T> = flow {
        if (!active) emitAll(source)
    }.catch { e -> if (!active) throw e }
}
