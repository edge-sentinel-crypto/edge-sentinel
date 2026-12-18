/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.data.sensor

import com.bp22intel.edgesentinel.sensor.*

import android.content.Context
import android.os.Build
import android.telephony.CellIdentityNr
import android.telephony.CellInfoCdma
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoWcdma
import android.telephony.CellSignalStrengthNr
import android.telephony.TelephonyDisplayInfo
import android.telephony.TelephonyManager
import androidx.annotation.RequiresApi
import com.bp22intel.edgesentinel.domain.model.CellTower
import com.bp22intel.edgesentinel.domain.model.NetworkType
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject

class CellInfoCollector @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val telephonyManager: TelephonyManager
        get() = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager

    @Volatile var coverage = SensorCoverageState(SensorSource.CELLULAR, Coverage.UNAVAILABLE)
        private set

    @Suppress("MissingPermission")
    fun servingContext(): com.bp22intel.edgesentinel.detection.detectors.ServingContext {
        val manager = telephonyManager
        val sub = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) manager.subscriptionId
            else android.telephony.SubscriptionManager.getDefaultDataSubscriptionId()
        return com.bp22intel.edgesentinel.detection.detectors.ServingContext(sub,
            runCatching { manager.isNetworkRoaming }.getOrNull(), false)
    }

    @Suppress("MissingPermission")
    fun getCurrentCellInfo(): List<CellTower> {
        val now = System.currentTimeMillis()
        val cellInfoList = try {
            telephonyManager.allCellInfo ?: emptyList()
        } catch (e: SecurityException) {
            coverage = SensorCoverageState(SensorSource.CELLULAR, Coverage.DENIED, "permission")
            return emptyList()
        }

        val elapsed = android.os.SystemClock.elapsedRealtime()
        val cells = cellInfoList.mapNotNull { cellInfo ->
            @Suppress("DEPRECATION")
            val stamp = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) cellInfo.timestampMillis
                else cellInfo.timeStamp / 1_000_000
            val age = elapsed - stamp
            if (stamp <= 0L || age !in 0..60_000L) return@mapNotNull null
            val capturedAt = now - age
            val isReg = cellInfo.isRegistered
            when {
                cellInfo is CellInfoLte -> {
                    val identity = cellInfo.cellIdentity
                    val signal = cellInfo.cellSignalStrength
                    val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        identity.mccString?.toIntOrNull() ?: -1
                    } else {
                        @Suppress("DEPRECATION")
                        val v = identity.mcc
                        v
                    }
                    val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        identity.mncString?.toIntOrNull() ?: -1
                    } else {
                        @Suppress("DEPRECATION")
                        val v = identity.mnc
                        v
                    }
                    CellTower(
                        id = 0,
                        cid = identity.ci.toLong(),
                        lacTac = identity.tac,
                        mcc = mcc,
                        mnc = mnc,
                        signalStrength = signal.dbm,
                        networkType = NetworkType.LTE,
                        latitude = null,
                        longitude = null,
                        firstSeen = capturedAt,
                        lastSeen = capturedAt,
                        timesSeen = 1,
                        earfcn = identity.earfcn,
                        pci = identity.pci,
                        isRegistered = isReg
                    )
                }
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && cellInfo is CellInfoNr -> {
                    // CellInfoNr is guarded by SDK_INT >= Q
                    extractNrCellTower(cellInfo, capturedAt).copy(isRegistered = isReg)
                }
                cellInfo is CellInfoGsm -> {
                    val identity = cellInfo.cellIdentity
                    val signal = cellInfo.cellSignalStrength
                    val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        identity.mccString?.toIntOrNull() ?: -1
                    } else {
                        @Suppress("DEPRECATION")
                        val v = identity.mcc
                        v
                    }
                    val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        identity.mncString?.toIntOrNull() ?: -1
                    } else {
                        @Suppress("DEPRECATION")
                        val v = identity.mnc
                        v
                    }
                    CellTower(
                        id = 0,
                        cid = identity.cid.toLong(),
                        lacTac = identity.lac,
                        mcc = mcc,
                        mnc = mnc,
                        signalStrength = signal.dbm,
                        networkType = NetworkType.GSM,
                        latitude = null,
                        longitude = null,
                        firstSeen = capturedAt,
                        lastSeen = capturedAt,
                        timesSeen = 1,
                        earfcn = identity.arfcn,
                        isRegistered = isReg
                    )
                }
                cellInfo is CellInfoWcdma -> {
                    val identity = cellInfo.cellIdentity
                    val signal = cellInfo.cellSignalStrength
                    val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        identity.mccString?.toIntOrNull() ?: -1
                    } else {
                        @Suppress("DEPRECATION")
                        val v = identity.mcc
                        v
                    }
                    val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        identity.mncString?.toIntOrNull() ?: -1
                    } else {
                        @Suppress("DEPRECATION")
                        val v = identity.mnc
                        v
                    }
                    CellTower(
                        id = 0,
                        cid = identity.cid.toLong(),
                        lacTac = identity.lac,
                        mcc = mcc,
                        mnc = mnc,
                        signalStrength = signal.dbm,
                        networkType = NetworkType.WCDMA,
                        latitude = null,
                        longitude = null,
                        firstSeen = capturedAt,
                        lastSeen = capturedAt,
                        timesSeen = 1,
                        earfcn = identity.uarfcn,
                        pci = identity.psc,
                        isRegistered = isReg
                    )
                }
                cellInfo is CellInfoCdma -> {
                    val identity = cellInfo.cellIdentity
                    val signal = cellInfo.cellSignalStrength
                    CellTower(
                        id = 0,
                        cid = identity.basestationId.toLong(),
                        lacTac = identity.networkId,
                        mcc = 0,
                        mnc = identity.systemId,
                        signalStrength = signal.dbm,
                        networkType = NetworkType.CDMA,
                        latitude = cdmaDegrees(identity.latitude, 90),
                        longitude = cdmaDegrees(identity.longitude, 180),
                        firstSeen = capturedAt,
                        lastSeen = capturedAt,
                        timesSeen = 1,
                        isRegistered = isReg
                    )
                }
                else -> null
            }?.takeIf { it.usableRadio() }
        }
        val capture = cells.maxOfOrNull { it.lastSeen }
        coverage = SensorCoverageState(SensorSource.CELLULAR,
            if (capture != null) Coverage.ACTIVE else if (cellInfoList.isEmpty()) Coverage.UNAVAILABLE else Coverage.STALE,
            capturedAtMs = capture, receivedElapsedMs = capture?.let { elapsed - (now - it) })
        return cells
    }

    /**
     * Extract a CellTower from CellInfoNr with all available NR-specific fields.
     *
     * Collects NCI, TAC, NR-ARFCN, PCI, and full signal strength measurements
     * (SS-RSRP, SS-RSRQ, SS-SINR, CSI-RSRP, CSI-RSRQ, CSI-SINR) where available.
     * NR-ARFCN and PCI are stored in the details for use by NrDetector.
     */
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun extractNrCellTower(cellInfo: CellInfoNr, timestamp: Long): CellTower {
        val identity = cellInfo.cellIdentity as CellIdentityNr
        val signal = cellInfo.cellSignalStrength as CellSignalStrengthNr

        // Use SS-RSRP as the primary signal strength metric for NR.
        // Falls back to generic dbm if SS-RSRP is unavailable.
        val signalDbm = if (signal.ssRsrp != Int.MAX_VALUE) {
            signal.ssRsrp
        } else {
            signal.dbm
        }

        return CellTower(
            id = 0,
            cid = identity.nci,
            lacTac = identity.tac,
            mcc = identity.mccString?.toIntOrNull() ?: -1,
            mnc = identity.mncString?.toIntOrNull() ?: -1,
            signalStrength = signalDbm,
            networkType = NetworkType.NR,
            latitude = null,
            longitude = null,
            firstSeen = timestamp,
            lastSeen = timestamp,
            timesSeen = 1,
            earfcn = identity.nrarfcn,
            pci = identity.pci
        )
    }

    /**
     * Get the NR override network type from TelephonyDisplayInfo.
     *
     * Returns a string indicating the NR connection mode:
     * - "NR_NSA" - Non-Standalone (EN-DC with LTE anchor)
     * - "NR_NSA_MMWAVE" - NSA on mmWave carrier
     * - "NR_ADVANCED" - NR with carrier aggregation
     * - "NR_SA" - Standalone (if dataNetworkType is NR)
     * - null - not on NR
     */
    @RequiresApi(Build.VERSION_CODES.R)
    @Suppress("MissingPermission")
    fun getOverrideNetworkType(): String? {
        return try {
            when (telephonyManager.dataNetworkType) {
                TelephonyManager.NETWORK_TYPE_NR -> "NR_SA"
                else -> null // Override type detection handled by TelephonyMonitor/NrMonitor
            }
        } catch (e: SecurityException) {
            null
        }
    }

    @Suppress("MissingPermission")
    fun getSignalStrength(): Int {
        return try {
            val cellInfoList = telephonyManager.allCellInfo ?: emptyList()
            val registeredCell = cellInfoList.firstOrNull { it.isRegistered } ?: return Int.MIN_VALUE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                registeredCell.cellSignalStrength.dbm
            } else {
                when (registeredCell) {
                    is CellInfoLte -> registeredCell.cellSignalStrength.dbm
                    is CellInfoGsm -> registeredCell.cellSignalStrength.dbm
                    is CellInfoWcdma -> registeredCell.cellSignalStrength.dbm
                    is CellInfoCdma -> registeredCell.cellSignalStrength.dbm
                    else -> {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && registeredCell is CellInfoNr) {
                            registeredCell.cellSignalStrength.dbm
                        } else {
                            Int.MIN_VALUE
                        }
                    }
                }
            }
        } catch (e: SecurityException) {
            Int.MIN_VALUE
        }
    }

    @Suppress("MissingPermission")
    fun getNetworkType(): NetworkType {
        return try {
            when (telephonyManager.dataNetworkType) {
                TelephonyManager.NETWORK_TYPE_GPRS,
                TelephonyManager.NETWORK_TYPE_EDGE -> NetworkType.GSM
                TelephonyManager.NETWORK_TYPE_CDMA,
                TelephonyManager.NETWORK_TYPE_1xRTT,
                TelephonyManager.NETWORK_TYPE_EVDO_0,
                TelephonyManager.NETWORK_TYPE_EVDO_A,
                TelephonyManager.NETWORK_TYPE_EVDO_B,
                TelephonyManager.NETWORK_TYPE_EHRPD -> NetworkType.CDMA
                TelephonyManager.NETWORK_TYPE_UMTS,
                TelephonyManager.NETWORK_TYPE_HSPA,
                TelephonyManager.NETWORK_TYPE_HSDPA,
                TelephonyManager.NETWORK_TYPE_HSUPA,
                TelephonyManager.NETWORK_TYPE_HSPAP -> NetworkType.WCDMA
                TelephonyManager.NETWORK_TYPE_LTE -> NetworkType.LTE
                TelephonyManager.NETWORK_TYPE_NR -> NetworkType.NR
                else -> NetworkType.UNKNOWN
            }
        } catch (e: SecurityException) {
            NetworkType.UNKNOWN
        }
    }
}

internal fun cdmaDegrees(raw: Int, bound: Int): Double? =
    (raw / 14400.0).takeIf { it in -bound.toDouble()..bound.toDouble() }

/** A raw LTE timing advance must never be attached by CID alone. */
@Suppress("DEPRECATION")
internal fun android.telephony.CellIdentityLte.timingIdentity(): com.bp22intel.edgesentinel.domain.model.TowerIdentity? {
    val country = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) mccString?.toIntOrNull() ?: return null else mcc
    val network = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) mncString?.toIntOrNull() ?: return null else mnc
    if (country !in 1..999 || network !in 0..999 || tac !in 0 until Int.MAX_VALUE || ci !in 0 until Int.MAX_VALUE) return null
    return com.bp22intel.edgesentinel.domain.model.TowerIdentity("LTE", country, network, tac, ci.toLong())
}
