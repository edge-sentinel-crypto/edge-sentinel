/*
 * Edge Sentinel - Cellular Threat Detection for Android
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 *
 * This software is proprietary and confidential. Unauthorized copying,
 * modification, distribution, or use of this software, in whole or in
 * part, is strictly prohibited without prior written permission from
 * BP22 Intel.
 */

package com.bp22intel.edgesentinel.fusion

import com.bp22intel.edgesentinel.domain.model.FusedThreatLevel
import com.bp22intel.edgesentinel.domain.model.SensorCategory

object FusionRuleSet {

    private val defaultRules = listOf(
        // CRITICAL: Coordinated attack - cell downgrade + WiFi evil twin + VPN drop
        FusionRule(
            id = "coordinated_attack",
            name = "Coordinated Interception Attack",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.NETWORK_DOWNGRADE.name),
                TriggerCondition(SensorCategory.WIFI, FusionEvent.EVIL_TWIN.name),
                TriggerCondition(SensorCategory.NETWORK, FusionEvent.VPN_DROP.name)
            ),
            resultingThreatLevel = FusedThreatLevel.CRITICAL,
            confidenceBoost = 0.4,
            narrativeTemplate = "Coordinated attack detected: your cellular connection was downgraded while a rogue WiFi access point appeared and your VPN was disrupted. This is a multi-vector interception attempt. {signals}"
        ),

        // CRITICAL: Targeted IMSI catcher - silent SMS + new tower + signal spike
        FusionRule(
            id = "imsi_catcher_targeted",
            name = "Targeted IMSI Catcher Attack",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.SILENT_SMS.name),
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.NEW_TOWER.name),
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.SIGNAL_SPIKE.name)
            ),
            resultingThreatLevel = FusedThreatLevel.CRITICAL,
            confidenceBoost = 0.5,
            narrativeTemplate = "Targeted IMSI catcher detected: a silent SMS was received, a new cell tower appeared, and signal strength spiked abnormally. You are likely being specifically targeted for interception. {signals}"
        ),

        // HIGH: New cell tower + new rogue AP at same time
        FusionRule(
            id = "dual_rogue_infrastructure",
            name = "Dual Rogue Infrastructure",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.NEW_TOWER.name),
                TriggerCondition(SensorCategory.WIFI, FusionEvent.ROGUE_AP.name)
            ),
            requireSameLocation = true,
            resultingThreatLevel = FusedThreatLevel.DANGEROUS,
            confidenceBoost = 0.3,
            narrativeTemplate = "A new cell tower and a rogue WiFi access point appeared simultaneously in your area. This suggests deployed interception infrastructure. {signals}"
        ),

        // HIGH: DNS hijack + TLS MITM - active network interception
        FusionRule(
            id = "active_network_interception",
            name = "Active Network Interception",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.NETWORK, FusionEvent.DNS_HIJACK.name),
                TriggerCondition(SensorCategory.NETWORK, FusionEvent.TLS_MITM.name)
            ),
            resultingThreatLevel = FusedThreatLevel.DANGEROUS,
            confidenceBoost = 0.4,
            narrativeTemplate = "DNS results and certificate validation both showed anomalies. Interception is possible, not confirmed. Switch to cellular data and a trusted VPN immediately. {signals}"
        ),

        // MEDIUM: BLE tracker + cell tower change - physical + electronic surveillance
        FusionRule(
            id = "combined_surveillance",
            name = "Combined Physical and Electronic Surveillance",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.BLUETOOTH, FusionEvent.TRACKER_DETECTED.name),
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.TOWER_CHANGE.name)
            ),
            resultingThreatLevel = FusedThreatLevel.ELEVATED,
            confidenceBoost = 0.2,
            narrativeTemplate = "A possible Bluetooth tracker was observed alongside cellular changes. You may be under combined physical and electronic surveillance. {signals}"
        ),

        // LOW standalone rules (single-sensor, context-dependent)
        FusionRule(
            id = "cell_downgrade_solo",
            name = "Cellular Network Downgrade",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.NETWORK_DOWNGRADE.name)
            ),
            resultingThreatLevel = FusedThreatLevel.ELEVATED,
            confidenceBoost = 0.0,
            narrativeTemplate = "Your phone switched to a lower-generation network (e.g. 2G). This could indicate a downgrade attack or normal roaming. Monitor for additional indicators. {signals}"
        ),

        // WiFi evil twin alone
        FusionRule(
            id = "evil_twin_solo",
            name = "WiFi Evil Twin Detected",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.WIFI, FusionEvent.EVIL_TWIN.name)
            ),
            resultingThreatLevel = FusedThreatLevel.ELEVATED,
            confidenceBoost = 0.1,
            narrativeTemplate = "A WiFi access point mimicking a known network was detected nearby. Avoid connecting to untrusted WiFi networks. {signals}"
        ),

        // VPN drop alone
        FusionRule(
            id = "vpn_drop_solo",
            name = "VPN Connection Dropped",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.NETWORK, FusionEvent.VPN_DROP.name)
            ),
            resultingThreatLevel = FusedThreatLevel.ELEVATED,
            confidenceBoost = 0.0,
            narrativeTemplate = "Your VPN connection dropped unexpectedly. This may expose your traffic to interception. Re-establish your VPN connection. {signals}"
        ),

        // Fake BTS standalone
        FusionRule(
            id = "fake_bts_solo",
            name = "Fake Base Station Detected",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.CELLULAR, FusionEvent.FAKE_BTS.name)
            ),
            resultingThreatLevel = FusedThreatLevel.DANGEROUS,
            confidenceBoost = 0.2,
            narrativeTemplate = "A suspected fake base station (IMSI catcher) was detected. Your cellular communications may be intercepted. {signals}"
        ),

        // BLE tracker alone
        FusionRule(
            id = "ble_tracker_solo",
            name = "Bluetooth Tracker Detected",
            triggerConditions = listOf(
                TriggerCondition(SensorCategory.BLUETOOTH, FusionEvent.TRACKER_DETECTED.name)
            ),
            resultingThreatLevel = FusedThreatLevel.ELEVATED,
            confidenceBoost = 0.1,
            narrativeTemplate = "A nearby tracking advertisement or repeated co-travel pattern was observed. Check your belongings for unwanted tracking devices. {signals}"
        )
    )

    private val customRules = java.util.concurrent.CopyOnWriteArrayList<FusionRule>()

    fun getAllRules(): List<FusionRule> = defaultRules + customRules

    fun addCustomRule(rule: FusionRule) {
        customRules.add(rule)
    }

    fun removeCustomRule(ruleId: String) {
        customRules.removeAll { it.id == ruleId }
    }

    fun clearCustomRules() {
        customRules.clear()
    }
}
