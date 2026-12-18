/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.widget

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.glance.GlanceId
import androidx.glance.GlanceModifier
import androidx.glance.action.actionStartActivity
import androidx.glance.action.clickable
import androidx.glance.appwidget.GlanceAppWidget
import androidx.glance.appwidget.GlanceAppWidgetReceiver
import androidx.glance.appwidget.provideContent
import androidx.glance.layout.Alignment
import androidx.glance.layout.Column
import androidx.glance.layout.Spacer
import androidx.glance.layout.fillMaxSize
import androidx.glance.layout.height
import androidx.glance.layout.padding
import androidx.glance.text.FontWeight
import androidx.glance.text.Text
import androidx.glance.text.TextStyle
import androidx.glance.unit.ColorProvider
import com.bp22intel.edgesentinel.MainActivity
import com.bp22intel.edgesentinel.service.StatusSnapshot

internal data class WidgetText(val label: String, val detail: String)

internal fun StatusSnapshot.widgetText(now: Long): WidgetText {
    if (!fresh(now)) return WidgetText("UNKNOWN", "No current scan")
    val summary = if (monitoringActive) coverageSummary else "Inactive"
    val time = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(updatedAtMs))
    return WidgetText(status, "$summary | $activeAlertCount open | $time")
}

class ThreatStatusWidget : GlanceAppWidget() {

    override suspend fun provideGlance(context: Context, id: GlanceId) {
        provideContent {
            val revision = StatusSnapshot.revision.collectAsState().value
            ThreatStatusContent(androidx.compose.runtime.remember(revision) { StatusSnapshot.read(context) })
        }
    }
}

@Composable
private fun ThreatStatusContent(snapshot: StatusSnapshot) {
    val text = snapshot.widgetText(System.currentTimeMillis())
    val statusColor = ColorProvider(when (text.label) {
        "THREAT" -> Color(0xFFEF4444)
        "WARNING" -> Color(0xFFF59E0B)
        else -> Color(0xFF94A3B8)
    })
    Column(
        modifier = GlanceModifier
            .fillMaxSize()
            .padding(12.dp)
            .clickable(actionStartActivity<MainActivity>()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "Edge Sentinel",
            style = TextStyle(
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium
            )
        )

        Spacer(modifier = GlanceModifier.height(8.dp))

        Text(
            text = text.label,
            style = TextStyle(
                color = statusColor,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold
            )
        )

        Spacer(modifier = GlanceModifier.height(6.dp))

        Text(
            text = text.detail,
            style = TextStyle(fontSize = 10.sp)
        )
    }
}

class ThreatStatusWidgetReceiver : GlanceAppWidgetReceiver() {
    override val glanceAppWidget: GlanceAppWidget = ThreatStatusWidget()
}
