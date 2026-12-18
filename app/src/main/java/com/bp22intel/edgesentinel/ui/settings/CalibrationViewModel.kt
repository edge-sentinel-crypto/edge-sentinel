/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.bp22intel.edgesentinel.calibration.CalibrationService
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class CalibrationViewModel @Inject constructor(
    private val calibrationService: CalibrationService
) : ViewModel() {

    val isCalibrating: StateFlow<Boolean> = calibrationService.isCalibrating
    val sampleCount: StateFlow<Int> = calibrationService.sampleCount
    val samples: StateFlow<List<CalibrationService.CalibrationSample>> = calibrationService.samples
    
    private val _calibrationResults = MutableStateFlow<CalibrationService.CalibrationResults?>(null)
    val calibrationResults = _calibrationResults.asStateFlow()
    
    private val _showInstructions = MutableStateFlow(true)
    val showInstructions = _showInstructions.asStateFlow()
    
    private val _exportMessage = MutableSharedFlow<String>()
    val exportMessage = _exportMessage.asSharedFlow()
    
    fun startCalibration() {
        _calibrationResults.value = null
        _showInstructions.value = false
        viewModelScope.launch { calibrationService.startCalibration(viewModelScope) }
    }
    
    fun stopCalibration() {
        viewModelScope.launch {
            val results = calibrationService.stopCalibration()
            _calibrationResults.value = results
            if (results == null) _exportMessage.emit("Insufficient synchronized measurements for a path-loss fit")
        }
    }
    
    fun dismissInstructions() {
        _showInstructions.value = false
    }
    
    fun showInstructions() {
        _showInstructions.value = true
    }
    
    fun exportCalibrationData() {
        viewModelScope.launch {
            try {
                val path = calibrationService.exportCalibrationData()
                _exportMessage.emit("Calibration summary saved: $path")
            } catch (e: Exception) {
                _exportMessage.emit("Failed to export calibration data: ${e.message}")
            }
        }
    }
    
    fun applyCalibrationResults() {
        if (_calibrationResults.value == null) return
        viewModelScope.launch {
            _exportMessage.emit(if (calibrationService.saveFit()) "Calibration fit saved" else "No fit saved")
        }
    }
}
