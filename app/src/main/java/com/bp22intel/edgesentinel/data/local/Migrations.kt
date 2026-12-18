/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 * Proprietary and confidential. See LICENSE.
 */

package com.bp22intel.edgesentinel.data.local

import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Explicit Room migrations for the Edge Sentinel database.
 *
 * Every schema step from v1..v12 that involves a structural change has an
 * explicit migration here. There is intentionally NO destructive fallback in
 * the Room builder: a missing migration must fail loudly in QA rather than
 * silently wiping a user's threat history, learned baselines and tower cache.
 *
 * DDL is kept byte-for-byte consistent with the exported schemas under
 * app/schemas so migrated databases validate against the Room schema.
 */
object Migrations {

    val MIGRATION_1_2 = object : Migration(1, 2) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `baselines` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `latitude` REAL NOT NULL,
                    `longitude` REAL NOT NULL,
                    `radius` REAL NOT NULL,
                    `label` TEXT,
                    `cell_towers_json` TEXT NOT NULL,
                    `wifi_aps_json` TEXT NOT NULL,
                    `ble_count_min` INTEGER NOT NULL,
                    `ble_count_max` INTEGER NOT NULL,
                    `network_type_dist_json` TEXT NOT NULL,
                    `observation_count` INTEGER NOT NULL,
                    `confidence` TEXT NOT NULL,
                    `created_at` INTEGER NOT NULL,
                    `updated_at` INTEGER NOT NULL,
                    `day_profile_json` TEXT,
                    `night_profile_json` TEXT
                )
                """.trimIndent()
            )
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `ble_devices` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `mac_address` TEXT NOT NULL,
                    `advertising_data_hash` TEXT NOT NULL,
                    `manufacturer_id` INTEGER,
                    `device_name` TEXT,
                    `first_seen` INTEGER NOT NULL,
                    `last_seen` INTEGER NOT NULL,
                    `location_clusters` TEXT NOT NULL,
                    `seen_count` INTEGER NOT NULL,
                    `is_tracker_type` INTEGER NOT NULL,
                    `tracker_protocol` TEXT
                )
                """.trimIndent()
            )
        }
    }

    val MIGRATION_2_3 = object : Migration(2, 3) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `known_towers` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `mcc` INTEGER NOT NULL,
                    `mnc` INTEGER NOT NULL,
                    `lac` INTEGER NOT NULL,
                    `cid` INTEGER NOT NULL,
                    `latitude` REAL NOT NULL,
                    `longitude` REAL NOT NULL,
                    `range` INTEGER NOT NULL,
                    `radio` TEXT NOT NULL,
                    `source` TEXT NOT NULL,
                    `updated` INTEGER NOT NULL
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE UNIQUE INDEX IF NOT EXISTS `index_known_towers_mcc_mnc_lac_cid` " +
                    "ON `known_towers` (`mcc`, `mnc`, `lac`, `cid`)"
            )
        }
    }

    val MIGRATION_3_4 = object : Migration(3, 4) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `trusted_networks` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `bssid` TEXT NOT NULL,
                    `ssid` TEXT NOT NULL,
                    `label` TEXT,
                    `added_at` INTEGER NOT NULL
                )
                """.trimIndent()
            )
        }
    }

    val MIGRATION_4_5 = object : Migration(4, 5) {
        override fun migrate(db: SupportSQLiteDatabase) {
            // Add samples column to known_towers (default 1 for existing rows).
            db.execSQL("ALTER TABLE known_towers ADD COLUMN samples INTEGER NOT NULL DEFAULT 1")
        }
    }

    val MIGRATION_5_6 = object : Migration(5, 6) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `alert_feedback` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `alert_id` INTEGER NOT NULL,
                    `threat_type` TEXT NOT NULL,
                    `feedback` TEXT NOT NULL,
                    `cell_id` INTEGER,
                    `lac` INTEGER,
                    `mcc` INTEGER,
                    `mnc` INTEGER,
                    `bssid` TEXT,
                    `signal_strength` INTEGER,
                    `latitude` REAL,
                    `longitude` REAL,
                    `timestamp` INTEGER NOT NULL,
                    `details_snapshot` TEXT NOT NULL
                )
                """.trimIndent()
            )
        }
    }

    val MIGRATION_6_7 = object : Migration(6, 7) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("ALTER TABLE cells ADD COLUMN earfcn INTEGER NOT NULL DEFAULT ${Int.MAX_VALUE}")
            db.execSQL("ALTER TABLE cells ADD COLUMN pci INTEGER NOT NULL DEFAULT ${Int.MAX_VALUE}")
        }
    }

    val MIGRATION_7_8 = object : Migration(7, 8) {
        override fun migrate(db: SupportSQLiteDatabase) {
            // Add ssid column to alert_feedback for SSID-level known network tracking
            db.execSQL("ALTER TABLE alert_feedback ADD COLUMN ssid TEXT DEFAULT NULL")
        }
    }

    val MIGRATION_8_9 = object : Migration(8, 9) {
        override fun migrate(db: SupportSQLiteDatabase) {
            // Add estimated_tower_positions table (schema v9). DDL matches the
            // exported Room schema 9.json exactly, including the tower_id PK.
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `estimated_tower_positions` (
                    `tower_id` TEXT NOT NULL,
                    `mcc` INTEGER NOT NULL,
                    `mnc` INTEGER NOT NULL,
                    `lac` INTEGER NOT NULL,
                    `cid` INTEGER NOT NULL,
                    `estimated_lat` REAL NOT NULL,
                    `estimated_lon` REAL NOT NULL,
                    `accuracy_meters` REAL NOT NULL,
                    `reading_count` INTEGER NOT NULL,
                    `last_updated` INTEGER NOT NULL,
                    `techniques` TEXT NOT NULL,
                    `confidence_score` REAL NOT NULL,
                    PRIMARY KEY(`tower_id`)
                )
                """.trimIndent()
            )
        }
    }

    /** Round 4 (D2): persisted per-(SSID, BSSID) Wi-Fi sighting records. DDL matches 10.json. */
    const val CREATE_WIFI_BSSID_SIGHTINGS_V10 =
        "CREATE TABLE IF NOT EXISTS `wifi_bssid_sightings` (`record_key` TEXT NOT NULL, " +
            "`ssid` TEXT NOT NULL, `bssid` TEXT NOT NULL, `first_seen` INTEGER NOT NULL, " +
            "`last_seen` INTEGER NOT NULL, `sightings` INTEGER NOT NULL, `sessions` INTEGER NOT NULL, " +
            "`security_type` TEXT NOT NULL, `last_counted_scan` INTEGER NOT NULL, " +
            "`last_session_id` INTEGER NOT NULL, PRIMARY KEY(`record_key`))"

    val MIGRATION_9_10 = object : Migration(9, 10) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(CREATE_WIFI_BSSID_SIGHTINGS_V10)
        }
    }

    val MIGRATION_10_11 = object : Migration(10, 11) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE INDEX IF NOT EXISTS migration_cell_recency ON cells(mcc,mnc,lac_tac,cid,last_seen,id)")
            // Deduplicate existing cells rows by (mcc, mnc, lac_tac, cid) preserving
            // MIN(first_seen), MAX(last_seen), and SUM(times_seen) before adding the unique index.
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `cells_dedup_tmp` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `cid` INTEGER NOT NULL,
                    `lac_tac` INTEGER NOT NULL,
                    `mcc` INTEGER NOT NULL,
                    `mnc` INTEGER NOT NULL,
                    `signal_strength` INTEGER NOT NULL,
                    `network_type` TEXT NOT NULL,
                    `latitude` REAL,
                    `longitude` REAL,
                    `first_seen` INTEGER NOT NULL,
                    `last_seen` INTEGER NOT NULL,
                    `times_seen` INTEGER NOT NULL,
                    `earfcn` INTEGER NOT NULL DEFAULT 2147483647,
                    `pci` INTEGER NOT NULL DEFAULT 2147483647
                )
                """.trimIndent()
            )
            db.execSQL(
                """
                INSERT INTO `cells_dedup_tmp` (
                    `id`, `cid`, `lac_tac`, `mcc`, `mnc`, `signal_strength`, `network_type`,
                    `latitude`, `longitude`, `first_seen`, `last_seen`, `times_seen`, `earfcn`, `pci`
                )
                SELECT
                    c.`id`,
                    c.`cid`,
                    c.`lac_tac`,
                    c.`mcc`,
                    c.`mnc`,
                    c.`signal_strength`,
                    c.`network_type`,
                    c.`latitude`,
                    c.`longitude`,
                    agg.`min_first_seen`,
                    agg.`max_last_seen`,
                    agg.`total_times_seen`,
                    c.`earfcn`,
                    c.`pci`
                FROM `cells` c
                INNER JOIN (
                    SELECT
                        `mcc`, `mnc`, `lac_tac`, `cid`,
                        MIN(`first_seen`) AS `min_first_seen`,
                        MAX(`last_seen`) AS `max_last_seen`,
                        SUM(`times_seen`) AS `total_times_seen`
                    FROM `cells`
                    GROUP BY `mcc`, `mnc`, `lac_tac`, `cid`
                ) agg ON c.mcc = agg.mcc AND c.mnc = agg.mnc AND c.lac_tac = agg.lac_tac
                    AND c.cid = agg.cid AND c.last_seen = agg.max_last_seen
                WHERE c.id = (SELECT MAX(t.id) FROM cells t WHERE t.mcc = c.mcc AND t.mnc = c.mnc
                    AND t.lac_tac = c.lac_tac AND t.cid = c.cid AND t.last_seen = c.last_seen)
                """.trimIndent()
            )
            db.execSQL("DELETE FROM `cells`")
            db.execSQL(
                """
                INSERT INTO `cells` (
                    `id`, `cid`, `lac_tac`, `mcc`, `mnc`, `signal_strength`, `network_type`,
                    `latitude`, `longitude`, `first_seen`, `last_seen`, `times_seen`, `earfcn`, `pci`
                )
                SELECT
                    `id`, `cid`, `lac_tac`, `mcc`, `mnc`, `signal_strength`, `network_type`,
                    `latitude`, `longitude`, `first_seen`, `last_seen`, `times_seen`, `earfcn`, `pci`
                FROM `cells_dedup_tmp`
                """.trimIndent()
            )
            db.execSQL("DROP TABLE `cells_dedup_tmp`")
            db.execSQL("DROP INDEX migration_cell_recency")

            // cells indices
            db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_cells_mcc_mnc_lac_cid` ON `cells` (`mcc`, `mnc`, `lac_tac`, `cid`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_cells_last_seen` ON `cells` (`last_seen`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_cells_cid` ON `cells` (`cid`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_cells_lac_tac` ON `cells` (`lac_tac`)")

            // known_towers secondary index
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_known_towers_mcc_updated` ON `known_towers` (`mcc`, `updated`)")

            // ble_devices indices
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_ble_devices_mac_address` ON `ble_devices` (`mac_address`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_ble_devices_advertising_data_hash` ON `ble_devices` (`advertising_data_hash`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_ble_devices_last_seen` ON `ble_devices` (`last_seen`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_ble_devices_is_tracker_type_last_seen` ON `ble_devices` (`is_tracker_type`, `last_seen`)")

            // alerts indices
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alerts_timestamp` ON `alerts` (`timestamp`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alerts_acknowledged_timestamp` ON `alerts` (`acknowledged`, `timestamp`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alerts_cell_id` ON `alerts` (`cell_id`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alerts_severity_timestamp` ON `alerts` (`severity`, `timestamp`)")

            // alert_feedback indices
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alert_feedback_alert_id` ON `alert_feedback` (`alert_id`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alert_feedback_threat_type_cell_id_feedback` ON `alert_feedback` (`threat_type`, `cell_id`, `feedback`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alert_feedback_threat_type_bssid_feedback` ON `alert_feedback` (`threat_type`, `bssid`, `feedback`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alert_feedback_threat_type_ssid_feedback` ON `alert_feedback` (`threat_type`, `ssid`, `feedback`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_alert_feedback_mcc_mnc_lac_cell_id` ON `alert_feedback` (`mcc`, `mnc`, `lac`, `cell_id`)")

            // scans index
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_scans_timestamp` ON `scans` (`timestamp`)")

            // estimated_tower_positions indices
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_estimated_tower_positions_mcc_mnc_lac_cid` ON `estimated_tower_positions` (`mcc`, `mnc`, `lac`, `cid`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_estimated_tower_positions_last_updated` ON `estimated_tower_positions` (`last_updated`)")

            // trusted_networks indices
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_trusted_networks_bssid` ON `trusted_networks` (`bssid`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_trusted_networks_ssid` ON `trusted_networks` (`ssid`)")

            // baselines index
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_baselines_updated_at` ON `baselines` (`updated_at`)")

            // wifi_bssid_sightings index
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_wifi_bssid_sightings_last_seen` ON `wifi_bssid_sightings` (`last_seen`)")
        }
    }

    val MIGRATION_11_12 = object : Migration(11, 12) {
        override fun migrate(db: SupportSQLiteDatabase) {
            // Replaceable public data is rebuilt in KnownTowerDatabase. SQLite INTEGER already holds Long.
            db.execSQL("DROP TABLE IF EXISTS known_towers")
            db.execSQL("DROP INDEX IF EXISTS index_cells_mcc_mnc_lac_cid")
            db.execSQL("CREATE UNIQUE INDEX index_cells_identity ON cells(mcc,mnc,lac_tac,cid,network_type)")
            // Old NR values were truncated. Never promote them to trusted full-width identities.
            db.execSQL("UPDATE cells SET network_type='UNKNOWN' WHERE network_type='NR'")
            db.execSQL("UPDATE cells SET latitude=NULL, longitude=NULL WHERE network_type='CDMA' AND (abs(latitude)>90 OR abs(longitude)>180)")
            db.execSQL("ALTER TABLE estimated_tower_positions ADD COLUMN radio TEXT NOT NULL DEFAULT 'UNKNOWN'")
            db.execSQL("UPDATE alerts SET cell_id=NULL WHERE cell_id=0 OR cell_id NOT IN (SELECT id FROM cells)")
            for (table in listOf("alerts", "alert_feedback")) {
                db.execSQL("ALTER TABLE $table ADD COLUMN target_key TEXT")
                db.execSQL("CREATE INDEX index_${table}_target_key ON $table(target_key)")
            }
        }
    }

    /** All migrations, in order, for registration with the Room builder. */
    val ALL: Array<Migration> = arrayOf(
        MIGRATION_1_2,
        MIGRATION_2_3,
        MIGRATION_3_4,
        MIGRATION_4_5,
        MIGRATION_5_6,
        MIGRATION_6_7,
        MIGRATION_7_8,
        MIGRATION_8_9,
        MIGRATION_9_10,
        MIGRATION_10_11,
        MIGRATION_11_12
    )
}
