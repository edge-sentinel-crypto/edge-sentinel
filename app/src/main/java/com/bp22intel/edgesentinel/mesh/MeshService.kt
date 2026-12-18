package com.bp22intel.edgesentinel.mesh

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.bp22intel.edgesentinel.notification.NotificationChannels
import com.bp22intel.edgesentinel.service.redact
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

@AndroidEntryPoint
class MeshService : Service() {
    @Inject lateinit var controller: MeshSessionController
    private var generation = -1L
    override fun onBind(intent: Intent?) = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val id = intent?.getLongExtra("session", -1) ?: -1
        if (!controller.current(id)) { stopSelfResult(startId); return START_NOT_STICKY }
        generation = id
        try {
            val notification = NotificationCompat.Builder(this, NotificationChannels.MESH)
                .setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Edge Sentinel")
                .setContentText("Peer session requested. Open Mesh for coverage and controls.")
                .setSilent(true).setOngoing(true).redact(this).build()
            ServiceCompat.startForeground(this, 2001, notification,
                if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0)
            controller.attach(id)
        } catch (_: Exception) { controller.fail(id, "Cannot start BLE foreground session") }
        return START_NOT_STICKY
    }
    override fun onDestroy() {
        controller.detached(generation)
        super.onDestroy()
    }
}
