package com.bp22intel.edgesentinel.diag

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagHardeningTest {
    private val parser = DiagMessageParser()

    private fun log(byte: Byte): ByteArray = ByteBuffer.allocate(15).order(ByteOrder.LITTLE_ENDIAN)
        .put(0x10).put(0).putShort(13).putShort(DiagMessageParser.LOG_GSM_RR_SIGNALING.toShort())
        .putLong(0L).put(byte).array()

    @Test fun truncatedHeadersAndEmptyPayloadAreRejected() {
        val valid = log(1)
        for (length in 0..14) assertNull(parser.parseLogMessage(valid.copyOf(length)))
        assertArrayEquals(byteArrayOf(1), parser.parseLogMessage(valid)?.payload)
        assertNull(parser.parseLogMessage(valid.copyOf().apply { this[2] = 99 }))
    }

    @Test fun malformedLogDoesNotDropSurroundingHdlcFrames() {
        val batch = listOf(log(0x7E), log(0).copyOf(12), log(0).copyOf(13), log(0x7D))
            .fold(byteArrayOf()) { bytes, frame -> bytes + parser.frameHdlc(frame) }
        val parsed = parser.deframeHdlc(batch).mapNotNull(parser::parseLogMessage)
        assertEquals(listOf(0x7E, 0x7D), parsed.map { it.payload.single().toInt() })
    }

    @Test fun unansweredProbeIsKilledAfterBoundedWait() {
        val process = PendingApproval()
        assertFalse(RootChecker().awaitProbe(process, 50))
        assertTrue(process.killed)
    }

    @Test fun interruptedProbeIsAlsoKilled() {
        val process = PendingApproval(interrupt = true)
        assertThrows(InterruptedException::class.java) { RootChecker().awaitProbe(process, 50) }
        assertTrue(process.killed)
    }

    private class PendingApproval(private val interrupt: Boolean = false) : Process() {
        var killed = false
        override fun waitFor(): Int = error("Unbounded wait")
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
            assertEquals(50L, timeout)
            assertEquals(TimeUnit.MILLISECONDS, unit)
            if (interrupt) throw InterruptedException()
            return false
        }
        override fun isAlive() = !killed
        override fun exitValue(): Int = error("No exit status while waiting")
        override fun destroy() = error("Must forcibly terminate")
        override fun destroyForcibly(): Process = apply { killed = true }
        override fun getInputStream() = ByteArrayInputStream(byteArrayOf())
        override fun getErrorStream() = ByteArrayInputStream(byteArrayOf())
        override fun getOutputStream() = ByteArrayOutputStream()
    }
}
