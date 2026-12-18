package com.bp22intel.edgesentinel.mesh

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object MeshProtocol {
    const val VERSION: Byte = 3
    const val POLL: Byte = 1
    const val HEARTBEAT: Byte = 2
    const val OBSERVATION: Byte = 3
    const val MAX_FRAME = 176
    val SERVICE: UUID = UUID.fromString("ed9e5e71-1ae1-4d3a-b5c7-ae5b00000001")
    val SHARE: UUID = UUID.fromString("ed9e5e71-1ae1-4d3a-b5c7-ae5b00000013")
    val random = SecureRandom()
    fun invite(): String = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
}

/** One window per pairwise enrollment. An old packet cannot move the window. */
internal class ReplayWindow {
    private var high = 0L
    private var seen = 0L
    fun accept(sequence: Long): Boolean {
        if (sequence <= 0) return false
        if (sequence > high) {
            val delta = sequence - high
            seen = if (delta >= 64) 1 else (seen shl delta.toInt()) or 1
            high = sequence
            return true
        }
        val age = high - sequence
        if (age >= 64) return false
        val mask = 1L shl age.toInt()
        if (seen and mask != 0L) return false
        seen = seen or mask
        return true
    }
}

/** Pairwise out-of-band, single-session PSK. Never broadcast a code or persist session keys. */
internal class PeerChannel(code: String, creator: Boolean) {
    private val window = ReplayWindow()
    private val sessionPseudonym = MeshProtocol.random.nextLong()
    private var seqNo = 0L
    private var remote: Long? = null
    val peerId get() = remote?.toULong()?.toString(16)
    private fun mac(key: ByteArray, bytes: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256")); doFinal(bytes)
    }
    private fun derive(code: String, role: Boolean, purpose: String) = mac(code.toByteArray(Charsets.US_ASCII),
        "edge-mesh/v3/$role/$purpose".toByteArray())
    private val tx = derive(code, creator, "auth")
    private val rx = derive(code, !creator, "auth")
    private val txBody = derive(code, creator, "body")
    private val rxBody = derive(code, !creator, "body")
    private var retired = false
    @Synchronized fun clear() {
        retired = true
        listOf(tx, rx, txBody, rxBody).forEach { it.fill(0) }
        remote = null
    }
    data class Message(val type: Byte, val request: Long, val body: ByteArray, val sender: String)
    private fun crypt(key: ByteArray, mode: Int, iv: ByteArray, header: ByteArray, body: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD(header); doFinal(body)
        }
    @Synchronized fun seal(type: Byte, request: Long, body: ByteArray = byteArrayOf(), now: Long = System.currentTimeMillis()): ByteArray {
        check(!retired && seqNo < Long.MAX_VALUE)
        require(body.size <= MeshProtocol.MAX_FRAME - 94)
        val iv = ByteArray(12).also(MeshProtocol.random::nextBytes)
        val header = ByteBuffer.allocate(46).put(MeshProtocol.VERSION).put(type).putLong(sessionPseudonym)
            .putLong(++seqNo).putLong(now).putLong(request).put(iv).array()
        val bytes = header + crypt(txBody, Cipher.ENCRYPT_MODE, iv, header, body)
        return bytes + mac(tx, bytes)
    }
    @Synchronized fun open(frame: ByteArray, expectedRequest: Long?, now: Long = System.currentTimeMillis()): Message? {
        if (retired || frame.size !in 94..MeshProtocol.MAX_FRAME) return null
        val bytes = frame.copyOf(frame.size - 32)
        if (!MessageDigest.isEqual(mac(rx, bytes), frame.copyOfRange(bytes.size, frame.size))) return null
        val source = ByteBuffer.wrap(bytes)
        if (source.get() != MeshProtocol.VERSION) return null
        val type = source.get()
        val sender = source.long
        val sequence = source.long
        val sent = source.long
        val request = source.long
        if (sent !in (now - 30_000)..(now + 5_000) || sender == sessionPseudonym ||
            (remote != null && remote != sender)) return null
        if (expectedRequest == null) {
            if (type != MeshProtocol.POLL) return null
        } else if (request != expectedRequest || type !in MeshProtocol.HEARTBEAT..MeshProtocol.OBSERVATION) return null
        val iv = ByteArray(12).also { source.get(it) }
        val body = runCatching { crypt(rxBody, Cipher.DECRYPT_MODE, iv, bytes.copyOf(46), bytes.copyOfRange(46, bytes.size)) }.getOrNull() ?: return null
        if (type != MeshProtocol.OBSERVATION && body.isNotEmpty()) return null
        if (!window.accept(sequence)) return null
        remote = sender
        return Message(type, request, body, requireNotNull(peerId))
    }
}
