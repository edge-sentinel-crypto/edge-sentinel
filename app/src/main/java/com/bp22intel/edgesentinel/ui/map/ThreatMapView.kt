/*
 * Edge Sentinel — Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.map

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.BitmapDrawable
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MyLocation
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.bp22intel.edgesentinel.detection.geo.GeolocatedThreat
import com.bp22intel.edgesentinel.detection.geo.HeatMapPoint
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import com.bp22intel.edgesentinel.ui.theme.StatusClear
import com.bp22intel.edgesentinel.ui.theme.Surface
import com.bp22intel.edgesentinel.ui.theme.TextSecondary
import org.osmdroid.util.BoundingBox
import org.osmdroid.util.GeoPoint
import org.osmdroid.views.CustomZoomButtonsController
import org.osmdroid.views.MapView
import org.osmdroid.views.overlay.Marker

/**
 * Creates a colored circle bitmap with a category letter for use as a map marker icon.
 */
private fun createMarkerBitmap(
    threatLevel: ThreatLevel,
    category: SensorCategory,
    sizePx: Int = 48
): Bitmap {
    val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)

    val fillColor = when (threatLevel) {
        ThreatLevel.CLEAR -> 0xFF4CAF50.toInt()
        ThreatLevel.SUSPICIOUS -> 0xFFFF9800.toInt()
        ThreatLevel.THREAT -> 0xFFF44336.toInt()
    }

    // Outer glow
    val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = fillColor
        alpha = 80
        style = Paint.Style.FILL
    }
    canvas.drawCircle(sizePx / 2f, sizePx / 2f, sizePx / 2f, glowPaint)

    // Inner fill
    val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = fillColor
        style = Paint.Style.FILL
    }
    canvas.drawCircle(sizePx / 2f, sizePx / 2f, sizePx / 2f * 0.7f, fillPaint)

    // Category letter
    val symbol = when (category) {
        SensorCategory.CELLULAR -> "C"
        SensorCategory.WIFI -> "W"
        SensorCategory.BLUETOOTH -> "B"
        SensorCategory.NETWORK -> "N"
        SensorCategory.BASELINE -> "R"
    }
    val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF000000.toInt()
        textSize = sizePx * 0.4f
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    }
    val textBounds = Rect()
    textPaint.getTextBounds(symbol, 0, symbol.length, textBounds)
    canvas.drawText(
        symbol,
        sizePx / 2f,
        sizePx / 2f + textBounds.height() / 2f,
        textPaint
    )

    return bitmap
}

/**
 * Composable that wraps an osmdroid MapView to display geolocated threats
 * on a dark-themed OpenStreetMap.
 */
@Composable
fun ThreatMapView(
    threats: List<GeolocatedThreat>,
    userLocation: Pair<Double, Double>,
    onThreatClick: (GeolocatedThreat) -> Unit,
    modifier: Modifier = Modifier,
    isNetworkAvailable: Boolean = true,
    heatMapPoints: List<HeatMapPoint> = emptyList(),
    heatMapEnabled: Boolean = false
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var selectedThreat by remember { mutableStateOf<GeolocatedThreat?>(null) }
    var hasCenteredOnce by remember { mutableStateOf(false) }

    // Configure osmdroid before constructing MapView
    val mapView = remember {
        ensureOsmdroidConfigured(context)
        MapView(context).apply {
            applyEdgeSentinelMapStyle()
            setMultiTouchControls(true)
            zoomController.setVisibility(CustomZoomButtonsController.Visibility.NEVER)
            setBackgroundColor(0xFF0D1117.toInt())
            minZoomLevel = 3.0
            maxZoomLevel = 19.0
        }
    }

    // Cache marker drawables to avoid reallocating Bitmaps on every GPS tick
    val userDotDrawable = remember(context) {
        val blueDot = Bitmap.createBitmap(36, 36, Bitmap.Config.ARGB_8888)
        val c = Canvas(blueDot)
        val outerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = 0x554488FF.toInt()
            style = Paint.Style.FILL
        }
        c.drawCircle(18f, 18f, 18f, outerPaint)
        val innerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = 0xFF4488FF.toInt()
            style = Paint.Style.FILL
        }
        c.drawCircle(18f, 18f, 10f, innerPaint)
        val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = 0xFFFFFFFF.toInt()
            style = Paint.Style.STROKE
            strokeWidth = 2f
        }
        c.drawCircle(18f, 18f, 10f, borderPaint)
        BitmapDrawable(context.resources, blueDot)
    }

    val threatDrawableCache = remember(context) {
        mutableMapOf<Pair<ThreatLevel, SensorCategory>, BitmapDrawable>()
    }

    fun getThreatDrawable(level: ThreatLevel, category: SensorCategory): BitmapDrawable {
        return threatDrawableCache.getOrPut(level to category) {
            BitmapDrawable(context.resources, createMarkerBitmap(level, category))
        }
    }

    fun centerOnPoints(points: List<GeoPoint>) {
        if (points.size > 1) {
            val boundingBox = BoundingBox.fromGeoPoints(points)
            mapView.post {
                try {
                    mapView.zoomToBoundingBox(boundingBox.increaseByScale(1.3f), true)
                } catch (_: Exception) {
                    mapView.controller.setZoom(15.0)
                    mapView.controller.setCenter(points.first())
                }
            }
        } else if (points.size == 1) {
            mapView.controller.setZoom(15.0)
            mapView.controller.setCenter(points.first())
        }
    }

    // Heat map overlay (persistent, updated separately)
    val heatMapOverlay = remember { HeatMapOverlay() }

    // Update heat map overlay when data or toggle changes
    LaunchedEffect(heatMapPoints, heatMapEnabled) {
        if (heatMapEnabled) {
            heatMapOverlay.setPoints(heatMapPoints)
        } else {
            heatMapOverlay.setPoints(emptyList())
        }
        mapView.invalidate()
    }

    val hasValidUserLocation = isValidCoordinate(userLocation.first, userLocation.second)

    // Update markers when threats or user location change
    LaunchedEffect(threats, userLocation, heatMapEnabled) {
        mapView.overlays.clear()

        // Add heat map overlay first (renders behind markers)
        if (heatMapEnabled) {
            mapView.overlays.add(heatMapOverlay)
        }

        val allPoints = mutableListOf<GeoPoint>()

        // User location marker (blue dot) - never plot Null Island (0.0, 0.0)
        if (hasValidUserLocation) {
            val userPoint = GeoPoint(userLocation.first, userLocation.second)
            val userMarker = Marker(mapView).apply {
                position = userPoint
                setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_CENTER)
                title = "Your Location"
                icon = userDotDrawable
            }
            mapView.overlays.add(userMarker)
            allPoints.add(userPoint)
        }

        // Threat markers
        threats.forEach { threat ->
            if (isValidCoordinate(threat.latitude, threat.longitude)) {
                val point = GeoPoint(threat.latitude, threat.longitude)
                val marker = Marker(mapView).apply {
                    position = point
                    setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_CENTER)
                    title = threat.label
                    snippet = "${threat.category.label} - ${threat.threatLevel.label}"
                    icon = getThreatDrawable(threat.threatLevel, threat.category)
                    setOnMarkerClickListener { _, _ ->
                        selectedThreat = threat
                        onThreatClick(threat)
                        true
                    }
                }
                mapView.overlays.add(marker)
                allPoints.add(point)
            }
        }

        // Only auto-center once on the first valid fix so user pan/zoom is respected
        if (!hasCenteredOnce && allPoints.isNotEmpty()) {
            centerOnPoints(allPoints)
            hasCenteredOnce = true
        }

        mapView.invalidate()
    }

    // Lifecycle management for osmdroid with proper onDetach cleanup
    DisposableEffect(lifecycleOwner, mapView) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> mapView.onResume()
                Lifecycle.Event.ON_PAUSE -> mapView.onPause()
                else -> {}
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        mapView.onResume()
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            mapView.onPause()
            mapView.onDetach()
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        AndroidView(
            factory = { mapView },
            modifier = Modifier.fillMaxSize()
        )

        // Network warning or GPS acquiring status
        if (!isNetworkAvailable) {
            Card(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 8.dp),
                colors = CardDefaults.cardColors(
                    containerColor = Surface.copy(alpha = 0.9f)
                ),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(
                    text = "Map requires network - showing cached tiles",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                )
            }
        } else if (!hasValidUserLocation) {
            Card(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 8.dp),
                colors = CardDefaults.cardColors(
                    containerColor = Surface.copy(alpha = 0.9f)
                ),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(
                    text = "Acquiring GPS fix...",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                )
            }
        }

        // Manual recenter button so user controls camera resets
        if (hasValidUserLocation) {
            IconButton(
                onClick = {
                    val points = buildList {
                        add(GeoPoint(userLocation.first, userLocation.second))
                        threats.filter { isValidCoordinate(it.latitude, it.longitude) }
                            .forEach { add(GeoPoint(it.latitude, it.longitude)) }
                    }
                    centerOnPoints(points)
                },
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(end = 8.dp, bottom = 28.dp)
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .background(Surface.copy(alpha = 0.9f), CircleShape)
            ) {
                Icon(
                    imageVector = Icons.Default.MyLocation,
                    contentDescription = "Recenter map",
                    tint = StatusClear
                )
            }
        }

        // OSM attribution
        Text(
            text = "© OpenStreetMap contributors",
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary.copy(alpha = 0.7f),
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(4.dp)
        )

        // Selected threat popup
        selectedThreat?.let { threat ->
            ThreatInfoPopup(
                threat = threat,
                onDismiss = { selectedThreat = null },
                modifier = Modifier.align(Alignment.TopEnd)
            )
        }
    }
}
