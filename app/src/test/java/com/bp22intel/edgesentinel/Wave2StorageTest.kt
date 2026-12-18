package com.bp22intel.edgesentinel

import com.bp22intel.edgesentinel.data.sensor.cdmaDegrees
import com.bp22intel.edgesentinel.data.local.SqlCipherMigrator
import com.bp22intel.edgesentinel.detection.tower.OfflineTowerPackImporter
import com.bp22intel.edgesentinel.domain.model.TowerIdentity
import com.bp22intel.edgesentinel.domain.model.normalizeRadio
import com.bp22intel.edgesentinel.domain.model.validCid
import com.bp22intel.edgesentinel.service.RetentionMaintenance
import com.bp22intel.edgesentinel.travel.TravelModeState
import com.bp22intel.edgesentinel.travel.TravelState
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import org.junit.Assert.*
import org.junit.Test

class Wave2StorageTest {
    @Test fun liveReadingsRejectSentinelsButAccept36BitNci() {
        for (invalid in listOf(-1L, Int.MAX_VALUE.toLong(), Long.MAX_VALUE, 68719476736L)) assertFalse(validCid(invalid))
        assertTrue(validCid(68719476735L))
        assertEquals("NR", normalizeRadio("5G NR"))
        assertEquals("UMTS", normalizeRadio(" WCDMA "))
        val target = TowerIdentity("NR", 310, 260, 123, 68719476735L)
        assertNotEquals(target.key, target.copy(radio = "LTE").key)
        assertNotEquals(target.key, target.copy(mnc = 410).key)
    }

    @Test fun cdmaQuarterSecondsAreConvertedAndBounded() {
        assertEquals(-75.0, cdmaDegrees(-1080000, 180)!!, 0.0)
        assertEquals(40.0, cdmaDegrees(576000, 90)!!, 0.0)
        assertNull(cdmaDegrees(Int.MAX_VALUE, 90))
        assertNull(cdmaDegrees(1296001, 90))
    }

    @Test fun completedTripCannotDriftOrDefaultToAllHistory() {
        val active = TravelModeState(TravelState.ACTIVE, tripId = "trip", entryTimestamp = 200)
        assertEquals(350L, active.scope(350)!!.exitTimestamp)
        val closed = active.copy(state = TravelState.INACTIVE, exitTimestamp = 400)
        assertEquals(400L, closed.scope(999)!!.exitTimestamp)
        assertNull(closed.copy(exitTimestamp = null).scope(999))
        assertNull(closed.copy(exitTimestamp = 199).scope(999))
        assertNull(closed.copy(tripId = null).scope(999))
    }

    @Test fun retentionUsesSelectedPolicyOrDefersOnInvalidInput() {
        val day = 86400000L
        for (days in listOf(null, 7, 14, 30)) {
            assertEquals((60 - (days ?: 7)) * day, RetentionMaintenance.alertCutoff(60 * day, days))
        }
        assertTrue(runCatching { RetentionMaintenance.alertCutoff(60 * day, 0) }.isFailure)
    }

    @Test fun digestSignatureRejectsModifiedPayloadAndWrongKey() {
        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val signer = generator.generateKeyPair()
        val bytes = "1|GB|2|2026-12-17|100|1|sha|234:1".toByteArray()
        val signature = Signature.getInstance("SHA256withECDSA").run { initSign(signer.private); update(bytes); sign() }
        assertTrue(OfflineTowerPackImporter.verifySignature(signer.public, bytes, signature))
        assertFalse(OfflineTowerPackImporter.verifySignature(signer.public, bytes + 1, signature))
        assertFalse(OfflineTowerPackImporter.verifySignature(generator.generateKeyPair().public, bytes, signature))
    }

    @Test fun onlyExactSqliteHeadersTriggerLegacyMigration() {
        val file = File.createTempFile("es-sqlite", ".db")
        try {
            assertFalse(SqlCipherMigrator.plaintext(file))
            file.writeText("SQLite format 3\u0000payload")
            assertTrue(SqlCipherMigrator.plaintext(file))
            file.writeText("SQLite format 3Xpayload")
            assertFalse(SqlCipherMigrator.plaintext(file))
        } finally { file.delete() }
    }
}
