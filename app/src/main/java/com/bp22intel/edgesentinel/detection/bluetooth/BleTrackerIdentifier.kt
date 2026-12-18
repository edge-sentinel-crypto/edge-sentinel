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

import android.bluetooth.le.ScanRecord
import android.os.ParcelUuid
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Identifies known BLE tracker protocols from scan records.
 *
 * Supported trackers:
 * - Apple AirTag (Find My network): Service UUID 0x7DFC, manufacturer ID 0x004C
 * - Samsung SmartTag: manufacturer ID 0x0075
 * - Tile: manufacturer ID 0x0059
 * - Generic Find My network devices (Apple manufacturer data with tracker payload)
 */
@Singleton
class BleTrackerIdentifier @Inject constructor() {

    companion object {
        /** Apple Find My network service UUID. */
        val APPLE_FIND_MY_SERVICE_UUID: ParcelUuid =
            ParcelUuid.fromString("0000FE2C-0000-1000-8000-00805F9B34FB")

        /** Apple AirTag nearby service UUID (0x7DFC). */
        val AIRTAG_NEARBY_SERVICE_UUID: ParcelUuid =
            ParcelUuid.fromString("00007DFC-0000-1000-8000-00805F9B34FB")

        /** Apple manufacturer ID. */
        const val APPLE_MANUFACTURER_ID = 0x004C

        /** Samsung manufacturer ID. */
        const val SAMSUNG_MANUFACTURER_ID = 0x0075

        /** Tile manufacturer ID. */
        const val TILE_MANUFACTURER_ID = 0x0059

        /** Apple Find My advertisement type byte for separated devices. */
        private const val FIND_MY_SEPARATED_TYPE: Byte = 0x07
    }

    /**
     * Result of tracker identification.
     */
    data class TrackerIdentification(
        val protocol: TrackerProtocol,
        val confidence: Float,
        val details: String
    )

    /**
     * Known tracker protocols.
     */
    enum class TrackerProtocol(val displayName: String) {
        APPLE_AIRTAG("Apple AirTag"),
        APPLE_FIND_MY("Apple Find My"),
        SAMSUNG_SMARTTAG("Samsung SmartTag"),
        TILE("Tile"),
        GENERIC_TRACKER("Unknown Tracker")
    }

    /**
     * Analyze a BLE scan record to determine if it matches a known tracker protocol.
     *
     * @param scanRecord The BLE scan record from a scan result
     * @return Identification result if a tracker is detected, null otherwise
     */
    fun identify(scanRecord: ScanRecord?): TrackerIdentification? {
        if (scanRecord == null) return null

        // Check Apple AirTag / Find My first (most common tracker)
        identifyAppleTracker(scanRecord)?.let { return it }

        // Check Samsung SmartTag
        identifySamsungSmartTag(scanRecord)?.let { return it }

        // Check Tile
        identifyTile(scanRecord)?.let { return it }

        return null
    }

    /**
     * Identify Apple AirTag or Find My network devices.
     *
     * AirTag identification:
     * - Service UUID 0x7DFC in scan record
     * - Manufacturer ID 0x004C (Apple)
     * - Manufacturer data contains status byte indicating separated state
     */
    private fun identifyAppleTracker(scanRecord: ScanRecord): TrackerIdentification? {
        val payload = scanRecord.getManufacturerSpecificData(APPLE_MANUFACTURER_ID) ?: return null
        // Find My offline finding: type 0x12 and a 25-byte AD field. Not unique to AirTag.
        if (!isFindMyFrame(payload)) return null
        return TrackerIdentification(TrackerProtocol.APPLE_FIND_MY, 0.85f, "Apple Find My offline finding advertisement")
    }

    /**
     * Identify Samsung SmartTag devices.
     *
     * SmartTag identification:
     * - Manufacturer ID 0x0075 (Samsung)
     * - Specific payload structure in manufacturer data
     */
    private fun identifySamsungSmartTag(scanRecord: ScanRecord): TrackerIdentification? {
        val uuid = ParcelUuid.fromString("0000FD5A-0000-1000-8000-00805F9B34FB")
        val data = scanRecord.getServiceData(uuid) ?: return null
        if (data.size !in 18..31 || data.all { it == 0.toByte() }) return null
        return TrackerIdentification(TrackerProtocol.SAMSUNG_SMARTTAG, 0.75f, "SmartThings Find service data")
    }

    /**
     * Identify Tile tracker devices.
     *
     * Tile identification:
     * - Manufacturer ID 0x0059
     * - Tile-specific service UUIDs
     */
    private fun identifyTile(scanRecord: ScanRecord): TrackerIdentification? {
        val serviceUuids = scanRecord.serviceUuids
        if (serviceUuids != null) {
            val tileServiceUuid = ParcelUuid.fromString("0000FEED-0000-1000-8000-00805F9B34FB")
            if (tileServiceUuid in serviceUuids) {
                return TrackerIdentification(
                    protocol = TrackerProtocol.TILE,
                    confidence = 0.80f,
                    details = "Tile tracker detected (service UUID 0xFEED)"
                )
            }
        }

        return null
    }

    /**
     * Get the manufacturer ID from a scan record, if present.
     */
    fun getManufacturerId(scanRecord: ScanRecord?): Int? {
        if (scanRecord == null) return null
        val bytes = scanRecord.bytes ?: return null

        // Parse manufacturer specific data from raw bytes
        // Format: length, type (0xFF), company_id_low, company_id_high, data...
        var i = 0
        while (i < bytes.size - 1) {
            val length = bytes[i].toInt() and 0xFF
            if (length == 0 || i + length >= bytes.size) break
            val type = bytes[i + 1].toInt() and 0xFF
            if (type == 0xFF && length >= 3) {
                val companyId = (bytes[i + 2].toInt() and 0xFF) or
                    ((bytes[i + 3].toInt() and 0xFF) shl 8)
                return companyId
            }
            i += length + 1
        }
        return null
    }
}

/** Validate both the AD type and encoded length. A generic Apple vendor ID is insufficient. */
internal fun isFindMyFrame(payload: ByteArray): Boolean = payload.size == 27 &&
    payload[0] == 0x12.toByte() && payload[1] == 0x19.toByte() && (3..24).any { payload[it] != 0.toByte() }
