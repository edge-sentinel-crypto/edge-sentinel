package com.bp22intel.edgesentinel.mesh

import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.os.SystemClock

/** A read is authorized once, by the immediately preceding authenticated poll on this link. */
@SuppressLint("MissingPermission")
internal class MeshBleServer(private val context: Context, private val manager: BluetoothManager,
    private val current: () -> Boolean, private val answer: (ByteArray) -> Pair<ByteArray, Boolean>?,
    private val ready: (Boolean) -> Unit, private val sent: () -> Unit, private val fail: (String) -> Unit) {
    private val main = Handler(Looper.getMainLooper())
    private var server: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private val connected = mutableSetOf<BluetoothDevice>()
    private val replies = mutableMapOf<BluetoothDevice, Pair<Long, Pair<ByteArray, Boolean>>>()
    private fun dispatch(block: () -> Unit) {
        main.post {
            if (current()) try { block() } catch (_: Exception) { fail("BLE server unavailable. Check permissions.") }
        }
    }
    private val advertising = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) = dispatch { ready(true) }
        override fun onStartFailure(errorCode: Int) = dispatch { fail("BLE advertising failed ($errorCode)") }
    }
    private val callback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) = dispatch {
            if (status != BluetoothGatt.GATT_SUCCESS || service.uuid != MeshProtocol.SERVICE) {
                fail("GATT registration failed"); return@dispatch
            }
            ready(false)
            val data = AdvertiseData.Builder().setIncludeDeviceName(false).setIncludeTxPowerLevel(false)
                .addServiceUuid(ParcelUuid(MeshProtocol.SERVICE)).build()
            advertiser = requireNotNull(manager.adapter.bluetoothLeAdvertiser)
            advertiser!!.startAdvertising(AdvertiseSettings.Builder().setConnectable(true)
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED).build(), data, advertising)
        }
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) = dispatch {
            replies.remove(device)
            if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                if (connected.size >= 8) server?.cancelConnection(device) else {
                    connected.add(device)
                    main.postDelayed({
                        if (current() && connected.remove(device)) {
                            replies.remove(device); runCatching { server?.cancelConnection(device) }
                        }
                    }, 15_000)
                }
            } else connected.remove(device)
        }
        override fun onCharacteristicWriteRequest(device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray) = dispatch {
            replies.remove(device)
            val response = if (device in connected && !preparedWrite && responseNeeded && offset == 0 &&
                characteristic.uuid == MeshProtocol.SHARE && value.size == 94) answer(value) else null
            if (response != null) replies[device] = SystemClock.elapsedRealtime() to response
            if (responseNeeded) server?.sendResponse(device, requestId,
                if (response == null) BluetoothGatt.GATT_FAILURE else BluetoothGatt.GATT_SUCCESS, 0, null)
        }
        override fun onCharacteristicReadRequest(device: BluetoothDevice, requestId: Int,
            offset: Int, characteristic: BluetoothGattCharacteristic) = dispatch {
            val response = replies.remove(device)?.takeIf { offset == 0 && characteristic.uuid == MeshProtocol.SHARE &&
                SystemClock.elapsedRealtime() - it.first in 0..5000L }?.second
            if (server?.sendResponse(device, requestId,
                if (response != null) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE, 0, response?.first) == true &&
                response?.second == true) sent()
        }
    }
    fun start() {
        val service = BluetoothGattService(MeshProtocol.SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(BluetoothGattCharacteristic(MeshProtocol.SHARE,
            BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_WRITE,
            BluetoothGattCharacteristic.PERMISSION_READ or BluetoothGattCharacteristic.PERMISSION_WRITE))
        server = requireNotNull(manager.openGattServer(context, callback))
        check(server!!.addService(service))
    }
    fun stop() {
        main.removeCallbacksAndMessages(null)
        runCatching { advertiser?.stopAdvertising(advertising) }
        connected.forEach { runCatching { server?.cancelConnection(it) } }
        connected.clear(); replies.clear()
        runCatching { server?.close() }
        server = null; advertiser = null
    }
}
