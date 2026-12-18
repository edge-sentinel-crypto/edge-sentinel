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

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Bundle
import androidx.core.app.ActivityCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.data.local.entity.EstimatedTowerPositionEntity
import com.bp22intel.edgesentinel.detection.geo.GeolocatedThreat
import com.bp22intel.edgesentinel.detection.geo.HeatMapPoint
import com.bp22intel.edgesentinel.detection.geo.ThreatGeolocation
import com.bp22intel.edgesentinel.detection.geo.TowerPositionTracker
import com.bp22intel.edgesentinel.detection.wifi.WifiMonitor
import com.bp22intel.edgesentinel.domain.repository.AlertRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class ThreatMapViewModel @Inject constructor(
    private val alertRepository: AlertRepository,
    private val threatGeolocation: ThreatGeolocation,
    private val towerPositionTracker: TowerPositionTracker,
    private val wifiMonitor: WifiMonitor,
    @ApplicationContext private val context: Context
) : ViewModel(), LocationListener {

    companion object {
        private const val LOCATION_UPDATE_MIN_TIME = 10000L // 10 seconds
        private const val LOCATION_UPDATE_MIN_DISTANCE = 10f // 10 meters
        private const val MAX_ALERTS_FOR_MAP = 50 // Limit to prevent performance issues

        /** Distance threshold (meters) before triggering a WiFi rescan on location change. */
        private const val WIFI_RESCAN_DISTANCE_METERS = 100.0
    }

    /** Location of the last WiFi rescan trigger, used to detect significant movement. */
    private var lastWifiScanLocation: Pair<Double, Double>? = null

    private val _geolocatedThreats = MutableStateFlow<List<GeolocatedThreat>>(emptyList())
    val geolocatedThreats: StateFlow<List<GeolocatedThreat>> = _geolocatedThreats.asStateFlow()

    /**
     * All persistently estimated tower positions from the continuous tracker.
     * These are plotted on the map as known tower locations with accuracy circles.
     */
    val estimatedTowerPositions: StateFlow<List<EstimatedTowerPositionEntity>> =
        towerPositionTracker.observeAllPositions()
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _userLocation = MutableStateFlow(Double.NaN to Double.NaN)
    val userLocation: StateFlow<Pair<Double, Double>> = _userLocation.asStateFlow()

    private val _refreshNonce = MutableStateFlow(0L)

    private val _isLocationEnabled = MutableStateFlow(false)
    val isLocationEnabled: StateFlow<Boolean> = _isLocationEnabled.asStateFlow()

    /**
     * Flattened heat map points from the geolocation engine.
     * All cells combined into a single list for rendering.
     */
    val heatMapPoints: StateFlow<List<HeatMapPoint>> = threatGeolocation.heatMapPoints
        .let { flow ->
            val mapped = MutableStateFlow<List<HeatMapPoint>>(emptyList())
            viewModelScope.launch {
                flow.collectLatest { map ->
                    mapped.value = map.values.flatten()
                }
            }
            mapped.asStateFlow()
        }

    private val locationManager: LocationManager by lazy {
        context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
    }

    init {
        observeAlertsAndGeolocate()
    }

    private var visible = false
    private var expiry: kotlinx.coroutines.Job? = null
    val fixDescription = MutableStateFlow("Waiting for a fresh receiver fix")
    private val providers = object : android.content.BroadcastReceiver() {
        override fun onReceive(context: Context, intent: android.content.Intent) {
            if (visible) registerProviders()
        }
    }
    fun resumeMap() {
        if (visible) return
        visible = true
        androidx.core.content.ContextCompat.registerReceiver(context, providers,
            android.content.IntentFilter(LocationManager.PROVIDERS_CHANGED_ACTION),
            androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED)
        registerProviders()
    }
    private fun forgetFix() {
        _isLocationEnabled.value = false
        _userLocation.value = Double.NaN to Double.NaN
        fixDescription.value = "No fresh receiver fix"
    }
    fun pauseMap() {
        if (!visible) return
        visible = false
        expiry?.cancel()
        forgetFix()
        context.unregisterReceiver(providers)
        runCatching { locationManager.removeUpdates(this) }
    }
    @android.annotation.SuppressLint("MissingPermission")
    private fun registerProviders() {
        forgetFix()
        runCatching { locationManager.removeUpdates(this) }
        if (!visible || !hasLocationPermission()) return
        val fixes = listOf(LocationManager.NETWORK_PROVIDER, LocationManager.GPS_PROVIDER).mapNotNull { provider ->
            runCatching {
                if (!locationManager.isProviderEnabled(provider)) return@runCatching null
                locationManager.requestLocationUpdates(provider, LOCATION_UPDATE_MIN_TIME, LOCATION_UPDATE_MIN_DISTANCE, this)
                locationManager.getLastKnownLocation(provider)
            }.getOrNull()
        }
        fixes.maxByOrNull { it.elapsedRealtimeNanos }?.let(::onLocationChanged)
    }

    private fun observeAlertsAndGeolocate() {
        viewModelScope.launch {
            combine(
                alertRepository.getRecentAlerts(MAX_ALERTS_FOR_MAP),
                _userLocation,
                _refreshNonce
            ) { alerts, location, _ ->
                Pair(alerts, location)
            }.collectLatest { (alerts, location) ->
                try {
                    val geolocated = threatGeolocation.geolocateThreats(
                        alerts = alerts,
                        userLat = location.first,
                        userLng = location.second
                    )
                    _geolocatedThreats.value = geolocated
                } catch (e: Exception) {
                    // Log error and continue with empty list
                    _geolocatedThreats.value = emptyList()
                }
            }
        }
    }

    fun updateUserLocation(latitude: Double, longitude: Double) {
        _userLocation.value = Pair(latitude, longitude)
    }

    fun refreshThreats() {
        _refreshNonce.value = _refreshNonce.value + 1L
    }

    private fun hasLocationPermission(): Boolean {
        return ActivityCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED ||
        ActivityCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_COARSE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
    }

    // LocationListener implementation
    override fun onLocationChanged(location: Location) {
        val age = (android.os.SystemClock.elapsedRealtimeNanos() - location.elapsedRealtimeNanos) / 1_000_000
        if (!visible || age !in 0..30_000L || !location.hasAccuracy()) return
        _isLocationEnabled.value = true
        expiry?.cancel()
        expiry = viewModelScope.launch {
            var seconds = age / 1000
            while (seconds < 30) {
                fixDescription.value = "${location.provider} receiver | ${seconds}s old | +/- ${location.accuracy.toInt()} m"
                kotlinx.coroutines.delay(1_000); seconds++
            }
            forgetFix()
        }
        val newLoc = Pair(location.latitude, location.longitude)
        _userLocation.value = newLoc

        // Trigger WiFi rescan when user has moved significantly from last scan position
        triggerWifiRescanIfMoved(newLoc)
    }

    /**
     * If the user has moved more than [WIFI_RESCAN_DISTANCE_METERS] from the
     * location of the last WiFi forced-scan, kick off a new scan so the WiFi
     * results reflect the current environment rather than the old one.
     */
    private fun triggerWifiRescanIfMoved(currentLocation: Pair<Double, Double>) {
        val lastLoc = lastWifiScanLocation
        if (lastLoc == null) {
            // First location fix - record and scan
            lastWifiScanLocation = currentLocation
            wifiMonitor.forceRescan()
            return
        }

        val distance = haversineMeters(
            lastLoc.first, lastLoc.second,
            currentLocation.first, currentLocation.second
        )
        if (distance >= WIFI_RESCAN_DISTANCE_METERS) {
            if (wifiMonitor.forceRescan()) {
                lastWifiScanLocation = currentLocation
            }
            // If throttled (returns false), keep the old lastWifiScanLocation
            // so we retry on the next location update.
        }
    }

    /** Haversine distance between two lat/lon points in meters. */
    private fun haversineMeters(
        lat1: Double, lon1: Double,
        lat2: Double, lon2: Double
    ): Double {
        val R = 6_371_000.0 // Earth radius in meters
        val dLat = Math.toRadians(lat2 - lat1)
        val dLon = Math.toRadians(lon2 - lon1)
        val a = kotlin.math.sin(dLat / 2).let { it * it } +
                kotlin.math.cos(Math.toRadians(lat1)) *
                kotlin.math.cos(Math.toRadians(lat2)) *
                kotlin.math.sin(dLon / 2).let { it * it }
        val c = 2 * kotlin.math.atan2(kotlin.math.sqrt(a), kotlin.math.sqrt(1 - a))
        return R * c
    }

    override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {
        // Handle provider status changes if needed
    }

    override fun onProviderEnabled(provider: String) = Unit
    override fun onProviderDisabled(provider: String) = Unit
    override fun onCleared() { pauseMap(); super.onCleared() }
}
