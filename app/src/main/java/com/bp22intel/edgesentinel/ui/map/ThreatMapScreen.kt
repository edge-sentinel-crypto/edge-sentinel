/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.map

import androidx.compose.foundation.gestures.detectTapGestures
import com.bp22intel.edgesentinel.service.FieldPolicy
import com.bp22intel.edgesentinel.ui.utils.TimeFormatUtils
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.pointerInput
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Map
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.TrackChanges
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.center
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.bp22intel.edgesentinel.detection.geo.GeolocatedThreat
import com.bp22intel.edgesentinel.detection.geo.HeatMapPoint
import com.bp22intel.edgesentinel.domain.model.SensorCategory
import com.bp22intel.edgesentinel.domain.model.ThreatLevel
import com.bp22intel.edgesentinel.ui.theme.BackgroundPrimary
import com.bp22intel.edgesentinel.ui.theme.StatusClear
import com.bp22intel.edgesentinel.ui.theme.StatusDangerous
import com.bp22intel.edgesentinel.ui.theme.StatusSuspicious
import com.bp22intel.edgesentinel.ui.theme.Surface
import com.bp22intel.edgesentinel.ui.theme.TextPrimary
import com.bp22intel.edgesentinel.ui.theme.TextSecondary
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/**
 * View mode for the threat map display.
 */
enum class MapViewMode { RADAR, MAP }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThreatMapScreen(
    viewModel: ThreatMapViewModel = hiltViewModel(),
    onBack: () -> Unit = {},
    onNavigateToSweep: () -> Unit = {}
) {
    androidx.lifecycle.compose.LifecycleResumeEffect(viewModel) {
        viewModel.resumeMap()
        onPauseOrDispose { viewModel.pauseMap() }
    }
    val fix by viewModel.fixDescription.collectAsStateWithLifecycle()
    val pack by OfflineMbtilesManager.pack.collectAsStateWithLifecycle()
    val quiet by FieldPolicy.quiet.collectAsStateWithLifecycle()
    val threats by viewModel.geolocatedThreats.collectAsStateWithLifecycle()
    val userLocation by viewModel.userLocation.collectAsStateWithLifecycle()
    val heatMapPoints by viewModel.heatMapPoints.collectAsStateWithLifecycle()
    var selectedThreat by remember { mutableStateOf<GeolocatedThreat?>(null) }
    var viewMode by rememberSaveable { mutableStateOf(MapViewMode.RADAR) }
    var heatMapEnabled by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(threats, viewMode) {
        if (selectedThreat !in threats || viewMode == MapViewMode.MAP) selectedThreat = null
    }
    // Live network connectivity observer for map mode
    val context = LocalContext.current
    var isNetworkAvailable by remember {
        mutableStateOf(
            try {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                val caps = cm.getNetworkCapabilities(cm.activeNetwork)
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            } catch (_: Exception) { false }
        )
    }

    DisposableEffect(context) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                isNetworkAvailable = true
            }
            override fun onLost(network: Network) {
                val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
                isNetworkAvailable =
                    caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            }
        }
        try {
            cm?.registerDefaultNetworkCallback(callback)
        } catch (_: Exception) {
            // Keep initial check value
        }
        onDispose {
            try {
                cm?.unregisterNetworkCallback(callback)
            } catch (_: Exception) {
                // Ignore if not registered
            }
        }
    }

    // Zoom: user-controllable range in meters (what the outer ring represents)
    val zoomLevels = remember { listOf(100.0, 250.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0) }
    var zoomIndex by rememberSaveable { mutableIntStateOf(2) }
    val maxDistance = zoomLevels[zoomIndex]

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "THREAT MAP",
                            color = StatusClear,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "${threats.size} contacts",
                            color = TextSecondary,
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = StatusClear
                        )
                    }
                },
                actions = {
                    Row(
                        modifier = Modifier.padding(end = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(0.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        // Heat map toggle
                        IconButton(
                            onClick = { heatMapEnabled = !heatMapEnabled },
                            modifier = Modifier
                                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                .background(
                                    if (heatMapEnabled) Color(0xFF3B82F6).copy(alpha = 0.2f)
                                    else Color.Transparent,
                                    CircleShape
                                )
                        ) {
                            Icon(
                                imageVector = Icons.Default.Layers,
                                contentDescription = "Toggle heat map",
                                tint = if (heatMapEnabled) Color(0xFF3B82F6) else TextSecondary,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        // Sweep mode button (distinct TrackChanges icon)
                        IconButton(
                            onClick = onNavigateToSweep,
                            modifier = Modifier
                                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                .background(Color.Transparent, CircleShape)
                        ) {
                            Icon(
                                imageVector = Icons.Default.TrackChanges,
                                contentDescription = "Sweep Mode",
                                tint = StatusClear,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        IconButton(
                            onClick = { viewMode = MapViewMode.RADAR },
                            modifier = Modifier
                                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                .background(
                                    if (viewMode == MapViewMode.RADAR) StatusClear.copy(alpha = 0.2f)
                                    else Color.Transparent,
                                    CircleShape
                                )
                        ) {
                            Icon(
                                imageVector = Icons.Default.Radar,
                                contentDescription = "Radar View",
                                tint = if (viewMode == MapViewMode.RADAR) StatusClear else TextSecondary,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        IconButton(
                            onClick = { viewMode = MapViewMode.MAP },
                            modifier = Modifier
                                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                .background(
                                    if (viewMode == MapViewMode.MAP) StatusClear.copy(alpha = 0.2f)
                                    else Color.Transparent,
                                    CircleShape
                                )
                        ) {
                            Icon(
                                imageVector = Icons.Default.Map,
                                contentDescription = "Map View",
                                tint = if (viewMode == MapViewMode.MAP) StatusClear else TextSecondary,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = BackgroundPrimary
                )
            )
        },
        containerColor = BackgroundPrimary
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(paddingValues)
        ) {
            Text(fix, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
            if (viewMode == MapViewMode.MAP) Text(pack?.description ?: if (quiet) "Network-Quiet: cached tiles only" else "Online OpenStreetMap",
                style = MaterialTheme.typography.bodySmall, color = TextSecondary)
            // Tactical Radar / Map Display
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .padding(16.dp)
            ) {
                when (viewMode) {
                    MapViewMode.RADAR -> {
                        TacticalRadarCanvas(
                            threats = threats,
                            userLocation = userLocation,
                            maxRangeMeters = maxDistance,
                            heatMapPoints = if (heatMapEnabled) heatMapPoints else emptyList(),
                            onThreatClick = { threat ->
                                selectedThreat = threat
                            },
                            onZoomIn = { if (zoomIndex > 0) zoomIndex-- },
                            onZoomOut = { if (zoomIndex < zoomLevels.size - 1) zoomIndex++ }
                        )

                        // Zoom controls (radar only) with accessible 48dp touch targets
                        Column(
                            modifier = Modifier
                                .align(Alignment.CenterEnd)
                                .padding(end = 4.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            IconButton(
                                onClick = { if (zoomIndex > 0) zoomIndex-- },
                                modifier = Modifier
                                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                    .semantics { contentDescription = "Zoom in radar range" }
                                    .background(Surface.copy(alpha = 0.85f), CircleShape)
                            ) {
                                Text(
                                    "+",
                                    color = StatusClear,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.titleMedium
                                )
                            }
                            Text(
                                text = if (maxDistance >= 1000) "${(maxDistance/1000).toInt()}km" else "${maxDistance.toInt()}m",
                                style = MaterialTheme.typography.labelSmall,
                                color = StatusClear,
                                modifier = Modifier.align(Alignment.CenterHorizontally)
                            )
                            IconButton(
                                onClick = { if (zoomIndex < zoomLevels.size - 1) zoomIndex++ },
                                modifier = Modifier
                                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                    .semantics { contentDescription = "Zoom out radar range" }
                                    .background(Surface.copy(alpha = 0.85f), CircleShape)
                            ) {
                                Text(
                                    "-",
                                    color = StatusClear,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.titleMedium
                                )
                            }
                        }

                        // Selected threat popup (radar mode)
                        selectedThreat?.let { threat ->
                            ThreatInfoPopup(
                                threat = threat,
                                onDismiss = { selectedThreat = null },
                                modifier = Modifier.align(Alignment.TopEnd)
                            )
                        }

                        // Heat map legend (radar mode)
                        androidx.compose.animation.AnimatedVisibility(
                            visible = heatMapEnabled && heatMapPoints.isNotEmpty(),
                            enter = fadeIn(),
                            exit = fadeOut(),
                            modifier = Modifier
                                .align(Alignment.BottomStart)
                                .padding(start = 4.dp, bottom = 4.dp)
                        ) {
                            HeatMapLegend()
                        }
                    }

                    MapViewMode.MAP -> {
                        ThreatMapView(
                            threats = threats,
                            userLocation = userLocation,
                            onThreatClick = { threat ->
                                selectedThreat = threat
                            },
                            selectedThreat = selectedThreat,
                            onDismiss = { selectedThreat = null },
                            isNetworkAvailable = isNetworkAvailable || quiet || pack != null,
                            heatMapPoints = heatMapPoints,
                            heatMapEnabled = heatMapEnabled,
                            modifier = Modifier.fillMaxSize()
                        )

                        // Heat map legend (map mode)
                        androidx.compose.animation.AnimatedVisibility(
                            visible = heatMapEnabled && heatMapPoints.isNotEmpty(),
                            enter = fadeIn(),
                            exit = fadeOut(),
                            modifier = Modifier
                                .align(Alignment.BottomStart)
                                .padding(start = 4.dp, bottom = 24.dp)
                        ) {
                            HeatMapLegend()
                        }
                    }
                }
            }

            // Legend
            ThreatMapLegend(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            )
        }
    }
}

@Composable
private fun TacticalRadarCanvas(
    threats: List<GeolocatedThreat>,
    userLocation: Pair<Double, Double>,
    maxRangeMeters: Double,
    heatMapPoints: List<HeatMapPoint> = emptyList(),
    onThreatClick: (GeolocatedThreat) -> Unit,
    onZoomIn: () -> Unit = {},
    onZoomOut: () -> Unit = {}
) {
    // Radar sweep animation
    val infiniteTransition = rememberInfiniteTransition(label = "radar_sweep")
    val sweepAngle by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 4000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "sweep_angle"
    )

    Canvas(
        modifier = Modifier
            .fillMaxSize()
            .pointerInput(threats, userLocation, maxRangeMeters) {
                detectTapGestures { tap ->
                    if (!isValidCoordinate(userLocation.first, userLocation.second)) return@detectTapGestures
                    val center = Offset(size.width / 2f, size.height / 2f)
                    val radius = min(size.width, size.height) / 2f - 32.dp.toPx()
                    threats.mapNotNull { threat ->
                        project(userLocation, threat, center, radius, maxRangeMeters)?.let { threat to (it - tap).getDistance() }
                    }.minByOrNull { it.second }?.takeIf { it.second <= 24.dp.toPx() }?.let { onThreatClick(it.first) }
                }
            }
            .pointerInput(Unit) {
                detectTransformGestures { _, _, zoom, _ ->
                    if (zoom < 0.95f) onZoomOut()
                    else if (zoom > 1.05f) onZoomIn()
                }
            }
    ) {
        val center = size.center
        val radius = min(size.width, size.height) / 2 - 32.dp.toPx()
        
        // Draw radar background
        drawRadarGrid(center, radius, maxRangeMeters)
        
        // Draw compass bearings
        drawCompassBearings(center, radius)
        
        // Draw heat map points (behind everything else) when user has a valid fix
        val validFix = isValidCoordinate(userLocation.first, userLocation.second)
        if (validFix && heatMapPoints.isNotEmpty()) {
            drawHeatMapOnRadar(heatMapPoints, center, radius, maxRangeMeters, userLocation)
        }

        // Draw user position (pulsing center dot)
        if (validFix) drawUserPosition(center)

        // Draw threats
        if (validFix) {
            drawThreats(threats, center, radius, maxRangeMeters, userLocation)
        }
        
        // Draw radar sweep
        drawRadarSweep(center, radius, sweepAngle)
    }
}

private fun DrawScope.drawRadarGrid(center: Offset, radius: Float, maxRangeMeters: Double) {
    val gridColor = StatusClear.copy(alpha = 0.3f)
    
    // Dynamic concentric circles - always 4 rings evenly spaced to the edge
    val ringCount = 4
    val visibleRanges = (1..ringCount).map { i ->
        (maxRangeMeters * i / ringCount)
    }
    
    visibleRanges.forEach { range ->
        val circleRadius = (range / maxRangeMeters).toFloat() * radius
        
        // Draw circle
        drawCircle(
            color = gridColor,
            radius = circleRadius,
            center = center,
            style = Stroke(width = 1.dp.toPx())
        )
        
        // Draw distance label on each ring
        val label = when {
            range >= 10000.0 -> "${"%.1f".format(range / 1000)}km"
            range >= 1000.0 -> "${"%.1f".format(range / 1000)}km"
            range >= 100.0 -> "${range.toInt()}m"
            else -> "${range.toInt()}m"
        }.replace(".0km", "km") // clean up "1.0km" → "1km"
        drawIntoCanvas { canvas ->
            val paint = android.graphics.Paint().apply {
                color = android.graphics.Color.argb(180, 88, 166, 92) // StatusClear with alpha
                textSize = 10.dp.toPx()
                isAntiAlias = true
                typeface = android.graphics.Typeface.create(
                    android.graphics.Typeface.DEFAULT, android.graphics.Typeface.BOLD
                )
            }
            // Position label just above the ring on the right side
            val textWidth = paint.measureText(label)
            canvas.nativeCanvas.drawText(
                label,
                center.x + 4.dp.toPx(),
                center.y - circleRadius - 3.dp.toPx(),
                paint
            )
        }
    }
    
    // Cross hairs
    drawLine(
        color = gridColor,
        start = Offset(center.x, center.y - radius),
        end = Offset(center.x, center.y + radius),
        strokeWidth = 1.dp.toPx()
    )
    drawLine(
        color = gridColor,
        start = Offset(center.x - radius, center.y),
        end = Offset(center.x + radius, center.y),
        strokeWidth = 1.dp.toPx()
    )
}

private fun DrawScope.drawCompassBearings(center: Offset, radius: Float) {
    val bearingColor = StatusClear.copy(alpha = 0.6f)
    val bearings = listOf(
        "N" to 0f,
        "E" to 90f,
        "S" to 180f,
        "W" to 270f
    )
    
    bearings.forEach { (label, degrees) ->
        val radians = Math.toRadians(degrees.toDouble())
        val x = center.x + radius * 0.9f * sin(radians).toFloat()
        val y = center.y - radius * 0.9f * cos(radians).toFloat()
        
        // Draw small bearing indicators instead of text to avoid nativeCanvas issues
        drawCircle(
            color = bearingColor,
            radius = 4.dp.toPx(),
            center = Offset(x, y)
        )
        // In a real implementation, you would use drawIntoCanvas for text
    }
}

private fun DrawScope.drawUserPosition(center: Offset) {
    // Pulsing green dot at center
    drawCircle(
        color = StatusClear,
        radius = 8.dp.toPx(),
        center = center
    )
    drawCircle(
        color = StatusClear.copy(alpha = 0.3f),
        radius = 12.dp.toPx(),
        center = center,
        style = Stroke(width = 2.dp.toPx())
    )
}

private fun DrawScope.drawThreats(
    threats: List<GeolocatedThreat>,
    center: Offset,
    radius: Float,
    maxRangeMeters: Double,
    userLocation: Pair<Double, Double>
) {
    threats.forEach { threat ->
        project(userLocation, threat, center, radius, maxRangeMeters)?.let { threatCenter ->
            // Threat color based on level
            val threatColor = when (threat.threatLevel) {
                ThreatLevel.CLEAR -> StatusClear
                ThreatLevel.SUSPICIOUS -> StatusSuspicious
                ThreatLevel.THREAT -> StatusDangerous
            }
            
            // Accuracy circle (uncertainty)
            val accuracyRadius = (threat.accuracyMeters / maxRangeMeters).toFloat() * radius
            drawCircle(
                color = threatColor.copy(alpha = 0.1f),
                radius = accuracyRadius,
                center = threatCenter
            )
            
            // Threat dot - size based on accuracy (larger = less precise)
            val dotSize = (10 + (threat.accuracyMeters / 100).coerceIn(0.0, 8.0)).dp.toPx()
            
            // Outer glow ring
            drawCircle(
                color = threatColor.copy(alpha = 0.4f),
                radius = dotSize * 1.5f,
                center = threatCenter
            )
            
            // Solid dot
            drawCircle(
                color = threatColor,
                radius = dotSize,
                center = threatCenter
            )
            
            // Category symbol in the dot
            val symbol = when (threat.category) {
                SensorCategory.CELLULAR -> "C"
                SensorCategory.WIFI -> "W"
                SensorCategory.BLUETOOTH -> "B"
                SensorCategory.NETWORK -> "N"
                SensorCategory.BASELINE -> "R"
            }
            drawIntoCanvas { canvas ->
                val textPaint = android.graphics.Paint().apply {
                    color = android.graphics.Color.BLACK
                    textSize = dotSize * 1.1f
                    isAntiAlias = true
                    textAlign = android.graphics.Paint.Align.CENTER
                    typeface = android.graphics.Typeface.create(
                        android.graphics.Typeface.DEFAULT, android.graphics.Typeface.BOLD
                    )
                }
                val textBounds = android.graphics.Rect()
                textPaint.getTextBounds(symbol, 0, symbol.length, textBounds)
                canvas.nativeCanvas.drawText(
                    symbol,
                    threatCenter.x,
                    threatCenter.y + textBounds.height() / 2f,
                    textPaint
                )
            }
        }
    }
}

private fun DrawScope.drawRadarSweep(center: Offset, radius: Float, sweepAngle: Float) {
    val sweepColor = StatusClear.copy(alpha = 0.6f)
    
    // Create sweep path
    val path = Path().apply {
        moveTo(center.x, center.y)
        lineTo(
            center.x + radius * sin(Math.toRadians(sweepAngle.toDouble())).toFloat(),
            center.y - radius * cos(Math.toRadians(sweepAngle.toDouble())).toFloat()
        )
    }
    
    rotate(degrees = sweepAngle, pivot = center) {
        drawLine(
            color = sweepColor,
            start = center,
            end = Offset(center.x, center.y - radius),
            strokeWidth = 3.dp.toPx()
        )
    }
}

@Composable
internal fun ThreatInfoPopup(
    threat: GeolocatedThreat,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    val threatColor = when (threat.threatLevel) {
        ThreatLevel.CLEAR -> StatusClear
        ThreatLevel.SUSPICIOUS -> StatusSuspicious
        ThreatLevel.THREAT -> StatusDangerous
    }

    Card(
        modifier = modifier
            .width(260.dp)
            .clickable { onDismiss() },
        colors = CardDefaults.cardColors(containerColor = Surface),
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = threat.category.icon,
                    contentDescription = null,
                    tint = threatColor,
                    modifier = Modifier.size(20.dp)
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = threat.category.label + " Threat",
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = threat.threatLevel.label.uppercase(),
                        style = MaterialTheme.typography.labelSmall,
                        color = threatColor,
                        fontWeight = FontWeight.Bold
                    )
                }
            }

            Text(
                text = threat.label,
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary,
                maxLines = 3
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Column {
                    Text("Distance", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                    Text(
                        text = if (threat.accuracyMeters >= 1000) "${"%,.1f".format(threat.accuracyMeters / 1000)}km"
                               else "${threat.accuracyMeters.toInt()}m",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                threat.signalStrengthDbm?.let { rssi ->
                    Column {
                        Text("Signal", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                        Text(
                            text = "$rssi dBm",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
                threat.bearing?.let { deg ->
                    Column {
                        Text("Bearing", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                        Text(
                            text = "${deg.toInt()}°",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            // Observation count and confidence indicator
            if (threat.observationCount > 0) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "📍",
                        style = MaterialTheme.typography.labelSmall
                    )
                    val obsText = if (threat.contributingDevices > 1) {
                        "${threat.observationCount} observations from ${threat.contributingDevices} devices"
                    } else {
                        "${threat.observationCount} observations"
                    }
                    Text(
                        text = obsText,
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSecondary,
                        fontWeight = FontWeight.Medium
                    )
                }
            }

            // Cooperative localization indicator
            if (threat.isCooperativelyLocated) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "⭐",
                        style = MaterialTheme.typography.labelSmall
                    )
                    Text(
                        text = "Located by ${threat.cooperativeDeviceCount} devices",
                        style = MaterialTheme.typography.labelSmall,
                        color = Color(0xFFF59E0B), // CoopGold
                        fontWeight = FontWeight.Medium
                    )
                }
            }

            Text(
                text = TimeFormatUtils.formatRelativeTimeCompact(threat.timestamp),
                style = MaterialTheme.typography.labelSmall,
                color = TextSecondary
            )
        }
    }
}

@Composable
private fun ThreatMapLegend(modifier: Modifier = Modifier) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = Surface.copy(alpha = 0.9f)),
        shape = RoundedCornerShape(8.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            horizontalArrangement = Arrangement.SpaceEvenly
        ) {
            LegendItem(
                color = StatusClear,
                label = "Clear"
            )
            LegendItem(
                color = StatusSuspicious,
                label = "Suspicious"
            )
            LegendItem(
                color = StatusDangerous,
                label = "Threat"
            )
        }
    }
}

@Composable
private fun LegendItem(
    color: Color,
    label: String
) {
    Row(
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(12.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = TextSecondary
        )
    }
}

/**
 * Draw heat map points on the radar canvas at their relative positions.
 * Points beyond maxRangeMeters are clipped to the edge.
 */
private fun DrawScope.drawHeatMapOnRadar(
    points: List<HeatMapPoint>,
    center: Offset,
    radius: Float,
    maxRangeMeters: Double,
    userLocation: Pair<Double, Double>
) {
    for (point in points) {
        val distance = calculateDistance(userLocation, Pair(point.lat, point.lng))
        if (distance > maxRangeMeters * 1.1) continue // slight margin then skip

        val normalizedDistance = (distance / maxRangeMeters).toFloat().coerceAtMost(1f)
        val bearing = calculateBearing(userLocation, Pair(point.lat, point.lng))
        val radians = Math.toRadians(bearing)

        val px = center.x + normalizedDistance * radius * sin(radians).toFloat()
        val py = center.y - normalizedDistance * radius * cos(radians).toFloat()

        // Color and size based on RSSI
        val (color, dotRadius) = when {
            point.rssi > -60 -> if (point.isPeer)
                Pair(Color(0x9906B6D4), 5.dp.toPx()) else Pair(Color(0x99FF1744), 5.dp.toPx())
            point.rssi > -80 -> if (point.isPeer)
                Pair(Color(0x883B82F6), 4.dp.toPx()) else Pair(Color(0x88FF9100), 4.dp.toPx())
            point.rssi > -100 -> if (point.isPeer)
                Pair(Color(0x776366F1), 3.dp.toPx()) else Pair(Color(0x7710B981), 3.dp.toPx())
            else -> if (point.isPeer)
                Pair(Color(0x558B5CF6), 2.5f.dp.toPx()) else Pair(Color(0x553B82F6), 2.5f.dp.toPx())
        }

        drawCircle(
            color = color,
            radius = dotRadius,
            center = Offset(px, py)
        )
    }
}

internal fun radarVector(from: Pair<Double, Double>, to: Pair<Double, Double>): Pair<Double, Double> {
    val longitude = (to.second - from.second + 540.0) % 360.0 - 180.0
    val east = Math.toRadians(longitude) * cos(Math.toRadians(from.first)) * 6_371_000
    val north = Math.toRadians(to.first - from.first) * 6_371_000
    return east to north
}

private fun calculateDistance(from: Pair<Double, Double>, to: Pair<Double, Double>) =
    radarVector(from, to).let { kotlin.math.hypot(it.first, it.second) }
private fun calculateBearing(from: Pair<Double, Double>, to: Pair<Double, Double>) =
    radarVector(from, to).let { Math.toDegrees(kotlin.math.atan2(it.first, it.second)) }

private fun project(origin: Pair<Double, Double>, threat: GeolocatedThreat, center: Offset, radius: Float, range: Double): Offset? {
    val (east, north) = radarVector(origin, threat.latitude to threat.longitude)
    if (kotlin.math.hypot(east, north) > range || radius <= 0) return null
    return center + Offset((east * radius / range).toFloat(), (-north * radius / range).toFloat())
}
