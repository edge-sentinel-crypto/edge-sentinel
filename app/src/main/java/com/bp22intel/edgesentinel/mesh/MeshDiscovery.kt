package com.bp22intel.edgesentinel.mesh

import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
import android.os.*

/** Connections, callbacks, and deadlines are scoped to a single controller generation. */
@SuppressLint("MissingPermission")
@Suppress("DEPRECATION")
internal class MeshDiscovery(private val context: Context, private val scanner: BluetoothLeScanner,
    private val peers: List<PeerChannel>, private val current: () -> Boolean,
    private val received: (PeerChannel.Message, Int) -> Boolean, private val fail: (String) -> Unit) {
    private val main = Handler(Looper.getMainLooper())
    private val clients = mutableMapOf<BluetoothDevice, BluetoothGatt>()
    private data class Attempt(var next: Long = 0, var index: Int = 0)
    private val nearby = mutableMapOf<BluetoothDevice, Attempt>()
    fun prune(): Int {
        nearby.entries.removeAll { it.value.next < SystemClock.elapsedRealtime() - 90_000L }
        return nearby.size
    }
    private val scan = object : ScanCallback() {
        override fun onScanFailed(errorCode: Int) { main.post { if (current()) fail("BLE scan failed ($errorCode)") } }
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            main.post {
                if (!current() || result.device in clients || clients.size >= 4) return@post
                if (result.device !in nearby && nearby.size >= 64) return@post
                val attempt = nearby.getOrPut(result.device) { Attempt() }
                val now = SystemClock.elapsedRealtime()
                if (now < attempt.next) return@post
                attempt.next = now + 8_000
                val index = attempt.index
                attempt.index = (index + 1) % peers.size
                try { connect(result.device, result.rssi, peers[index]) { attempt.index = index } }
                catch (_: SecurityException) { fail("Bluetooth permission revoked") }
                catch (_: Exception) { /* A peer may have left range. */ }
            }
        }
    }
    fun start() {
        scanner.startScan(listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(MeshProtocol.SERVICE)).build()),
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_BALANCED).build(), scan)
    }
    private fun close(gatt: BluetoothGatt) {
        clients.entries.removeAll { it.value === gatt }
        runCatching { gatt.disconnect() }; runCatching { gatt.close() }
    }
    private fun connect(device: BluetoothDevice, rssi: Int, key: PeerChannel, matched: () -> Unit) {
        val request = MeshProtocol.random.nextLong()
        val callback = object : BluetoothGattCallback() {
            private fun step(gatt: BluetoothGatt, status: Int, operation: () -> Boolean) {
                main.post {
                    if (clients[device] !== gatt) return@post
                    if (!current() || status != BluetoothGatt.GATT_SUCCESS || !runCatching(operation).getOrDefault(false)) close(gatt)
                }
            }
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) = step(gatt, status) {
                newState == BluetoothProfile.STATE_CONNECTED && gatt.requestMtu(185)
            }
            override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) = step(gatt, status) {
                mtu >= 180 && gatt.discoverServices()
            }
            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) = step(gatt, status) {
                val c = gatt.getService(MeshProtocol.SERVICE)?.getCharacteristic(MeshProtocol.SHARE) ?: return@step false
                val frame = key.seal(MeshProtocol.POLL, request)
                if (Build.VERSION.SDK_INT >= 33) gatt.writeCharacteristic(c, frame,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT) == BluetoothStatusCodes.SUCCESS
                else { c.value = frame; gatt.writeCharacteristic(c) }
            }
            override fun onCharacteristicWrite(gatt: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) = step(gatt, status) {
                c.uuid == MeshProtocol.SHARE && gatt.readCharacteristic(c)
            }
            override fun onCharacteristicRead(gatt: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray, status: Int) = step(gatt, status) {
                if (c.uuid == MeshProtocol.SHARE) key.open(value, request)?.let { if (received(it, rssi)) matched() }
                false
            }
            @Deprecated("Legacy callback before API 33")
            override fun onCharacteristicRead(gatt: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
                if (Build.VERSION.SDK_INT < 33) onCharacteristicRead(gatt, c, c.value ?: byteArrayOf(), status)
            }
        }
        val gatt = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE) ?: return
        clients[device] = gatt
        main.postDelayed({ if (clients[device] === gatt) close(gatt) }, 12_000)
    }
    fun stop() {
        main.removeCallbacksAndMessages(null)
        runCatching { scanner.stopScan(scan) }
        clients.values.toList().forEach(::close)
        nearby.clear()
    }
}
