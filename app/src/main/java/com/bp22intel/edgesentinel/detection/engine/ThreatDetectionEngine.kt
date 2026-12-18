/*
 * Edge Sentinel - Threat Detection Engine with Fusion Layer
 * Copyright (C) 2024-2026 BP22 Intel. All Rights Reserved.
 * Proprietary and confidential.
 *
 * Clean-room implementation. Detection-to-category mapping designed from
 * published IMSI-catcher detection research (see ThreatScorer for citations).
 * No third-party code.
 */

package com.bp22intel.edgesentinel.detection.engine

import com.bp22intel.edgesentinel.detection.detectors.*
import com.bp22intel.edgesentinel.sensor.usableRadio
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CancellationException

import com.bp22intel.edgesentinel.baseline.BaselineManager
import com.bp22intel.edgesentinel.detection.detectors.ThreatDetector
import com.bp22intel.edgesentinel.detection.scoring.ThreatScorer
import com.bp22intel.edgesentinel.domain.model.CellTower
import com.bp22intel.edgesentinel.domain.model.Confidence
import com.bp22intel.edgesentinel.domain.model.DetectionResult
import com.bp22intel.edgesentinel.domain.model.DetectionSensitivity
import com.bp22intel.edgesentinel.domain.model.NetworkType
import com.bp22intel.edgesentinel.domain.model.ThreatType
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Central detection engine that orchestrates all threat detectors, scoring,
 * and a fusion layer for compound attack pattern detection.
 *
 * Runs all registered [ThreatDetector] implementations in parallel, collects
 * non-null results, maps them to the six scoring categories defined by
 * [ThreatScorer], applies compound pattern detection, and returns results
 * sorted by severity (highest first).
 *
 * ## Fusion Layer
 *
 * Real IMSI catchers trigger multiple detectors simultaneously. The fusion
 * layer recognises four compound attack patterns derived from real-world
 * case studies (DC/Oslo government-quarter deployments, EFF Rayhunter
 * validated captures, LEER-3 military EW system observations):
 *
 * 1. **Classic Stingray** - Unknown CID + Strong signal + Network downgrade + Missing neighbors
 * 2. **Silent Interception** - Known CID spoofing + Signal slightly strong + Cipher downgrade
 * 3. **Tracking-Only** - Repeated registration failures + No cipher downgrade
 * 4. **Mobile IMSI Catcher** - Transient tower + Signal movement over time
 */
@Singleton
class ThreatDetectionEngine @Inject constructor(
    private val detectors: Set<@JvmSuppressWildcards ThreatDetector>,
    private val scorer: ThreatScorer,
    private val baselineManager: BaselineManager
) {

    /** Last computed scoring result, available for callers that need it. */
    @Volatile
    var lastScoringResult: ThreatScorer.ScoringResult? = null
        private set

    /**
     * Run all detectors against the current cell environment.
     *
     * @param cells      Currently visible cell towers.
     * @param history    Previously observed cell towers for baseline comparison.
     * @param sensitivity Detection sensitivity level that adjusts scoring thresholds.
     * @param latitude   Current GPS latitude (optional; enables baseline comparison).
     * @param longitude  Current GPS longitude (optional; enables baseline comparison).
     * @param isMoving   Whether the device is currently in motion (optional; enables environmental context).
     * @param speed      Current speed in m/s (optional; enables environmental context).
     * @return List of [DetectionResult] sorted by score descending (highest threat first).
     */
    suspend fun runScan(
        cells: List<CellTower>,
        history: List<CellTower>,
        sensitivity: DetectionSensitivity = DetectionSensitivity.MEDIUM,
        latitude: Double? = null,
        longitude: Double? = null,
        isMoving: Boolean? = null,
        speed: Double? = null
    ): List<DetectionResult> =
        runScanWithScore(cells, history, sensitivity, latitude, longitude, isMoving, speed).results

    /** N2: results and the scoring result of ONE scan, returned together. */
    data class ScanOutcome(
        val results: List<DetectionResult>,
        val scoringResult: ThreatScorer.ScoringResult?
    )

    /**
     * N2: scan-local variant of [runScan]. Callers (service, worker) must use the
     * returned [ScanOutcome.scoringResult], never the shared [lastScoringResult],
     * because the service and the worker can scan concurrently.
     */
    private val servingTimeline = ServingTimeline()
    private val neighborCounts = linkedMapOf<String, ArrayDeque<Pair<Long, Int>>>()

    @Synchronized
    private fun comparableCount(cells: List<CellTower>, frame: ServingFrame?): Int? {
        val anchor = frame?.current ?: return null
        val lat = anchor.latitude ?: return null
        val lon = anchor.longitude ?: return null
        val key = "${frame.context.subscriptionId}:${anchor.radio}:${anchor.mcc}:${anchor.mnc}:${(lat*500).toInt()}:${(lon*500).toInt()}"
        val history = neighborCounts.getOrPut(key) { ArrayDeque() }
        if (neighborCounts.size > 128) neighborCounts.remove(neighborCounts.keys.first())
        history.removeAll { anchor.lastSeen - it.first > 600_000 }
        val typical = if (history.size >= 3) history.map { it.second }.sorted()[history.size / 2] else null
        history.addLast(anchor.lastSeen to cells.filter { it.radio == anchor.radio && it.mcc == anchor.mcc && it.mnc == anchor.mnc }.distinctBy { it.identity }.size)
        if (history.size > 12) history.removeFirst()
        return typical
    }

    suspend fun runScanWithScore(
        cells: List<CellTower>,
        history: List<CellTower>,
        sensitivity: DetectionSensitivity = DetectionSensitivity.MEDIUM,
        latitude: Double? = null,
        longitude: Double? = null,
        isMoving: Boolean? = null,
        speed: Double? = null,
        servingContext: ServingContext = ServingContext(),
        receiverAccuracyM: Double? = null
    ): ScanOutcome = withContext(Dispatchers.Default) {
        val capturedNow = System.currentTimeMillis()
        val valid = cells.filter { it.usableRadio() && capturedNow - it.lastSeen in 0..60_000 }
        val inventory = history.filter { it.usableRadio() }
        val located = valid.map { it.copy(latitude = latitude, longitude = longitude) }
        val frame = servingTimeline.observe(located, servingContext)
        val typical = comparableCount(located, frame)
        val detectorResults = detectors.map { detector ->
            async {
                try {
                    when (detector) {
                        is NetworkDowngradeDetector -> detector.analyzeTransition(frame)
                        is TrackingPatternDetector -> detector.analyzeTransition(frame, inventory)
                        is NrDetector -> detector.analyzeFrame(located, inventory, frame)
                        is TemporalAnomalyDetector -> detector.analyzeMotion(located, inventory, isMoving, servingContext.subscriptionId)
                        is BehavioralBaselineDetector -> detector.analyzeForSubscription(located, servingContext.subscriptionId)
                        is FakeBtsDetector -> detector.analyzeSnapshot(located, inventory, typical)
                        else -> detector.analyze(located, inventory)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    // Individual detector failure must not crash the scan
                    null
                }
            }
        }

        val results = detectorResults.awaitAll().filterNotNull().toMutableList()
        // Never teach the local baseline a scan already flagged by a primary detector.
        val anomaly = if (latitude != null && longitude != null) {
            try {
                baselineManager.processObservation(latitude, longitude, valid, allowLearning = results.isEmpty())
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
        } else null

        // Convert a significant baseline anomaly into a DetectionResult
        if (anomaly != null && !anomaly.isNewLocation && anomaly.compositeScore > 0.3) {
            results.add(
                DetectionResult(
                    threatType = ThreatType.SIGNAL_ANOMALY,
                    score = anomaly.compositeScore * 5.0,
                    confidence = when {
                        anomaly.confidence.minObservations >= 20 -> Confidence.HIGH
                        anomaly.confidence.minObservations >= 10 -> Confidence.MEDIUM
                        else -> Confidence.LOW
                    },
                    summary = "RF environment deviates from learned baseline (%.0f%% anomaly)".format(
                        anomaly.compositeScore * 100
                    ),
                    details = anomaly.details
                )
            )
        }

        if (results.isEmpty()) {
            lastScoringResult = null
            return@withContext ScanOutcome(emptyList(), null)
        }

        // ---- Build category indicators from detection results ----
        // Track per-category contributor counts for weighted accumulation
        val indicators = mutableMapOf<String, Double>()
        val categoryCounts = mutableMapOf<String, Int>()

        // Multiple interpretations of one callback/transition are not confirmation.
        for (result in results.sortedByDescending { it.score }.distinctBy { it.details["lineageId"] ?: it.threatType.name }) {
            mapToCategories(result, indicators, categoryCounts)
        }

        computeEnvironmentalContext(valid, isMoving, speed, indicators, categoryCounts)

        // ---- Fusion: Compound attack pattern detection ----
        val compoundPatterns = detectCompoundPatterns(results)

        // Inject compound patterns as synthetic high-priority DetectionResults
        for (pattern in compoundPatterns) {
            results.add(
                DetectionResult(
                    threatType = ThreatType.COMPOUND_PATTERN,
                    score = pattern.confidence * 10.0,
                    confidence = if (pattern.confidence >= 0.85) Confidence.HIGH else Confidence.MEDIUM,
                    summary = "${pattern.name}: ${pattern.description}",
                    details = mapOf(
                        "compound_pattern" to pattern.name,
                        "compound_confidence" to "%.2f".format(java.util.Locale.ROOT, pattern.confidence),
                        "matched_indicators" to pattern.matchedIndicators.joinToString(", ")
                    )
                )
            )
        }

        // Compute composite score (determines overall threat level)
        val scoringResult = scorer.calculateScore(indicators, sensitivity, compoundPatterns)
        lastScoringResult = scoringResult

        // Return individual results ordered by severity, with this scan's score
        val withFix = if (latitude != null && longitude != null) results.map { result ->
            result.copy(details = result.details + mapOf("receiverLatitude" to latitude.toString(),
                "receiverLongitude" to longitude.toString()) +
                (receiverAccuracyM?.let { mapOf("receiverAccuracyM" to it.toString()) } ?: emptyMap()))
        } else results
        ScanOutcome(withFix.sortedByDescending { it.score }, scoringResult)
    }

    // -----------------------------------------------------------------
    // Category mapping
    // -----------------------------------------------------------------

    /**
     * Map a single [DetectionResult] into the six-category scoring model.
     *
     * Each [ThreatType] contributes to one or more categories based on the
     * nature of the detection. Values are accumulated via weighted-max so
     * that multiple independent detectors confirming the same category
     * produce a meaningful bonus beyond the single strongest signal.
     */
    private fun mapToCategories(
        result: DetectionResult,
        indicators: MutableMap<String, Double>,
        counts: MutableMap<String, Int>
    ) {
        when (result.threatType) {

            ThreatType.FAKE_BTS -> {
                // Unknown cell / strong-signal anomaly → signal + tower categories
                if (result.details.keys.any { it.startsWith("unknown_cid") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.9)
                }
                if (result.details.containsKey("missing_neighbors")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.8)
                }
                if (result.details.keys.any { it.startsWith("strong_signal") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.85)
                }
            }

            ThreatType.NETWORK_DOWNGRADE -> {
                // RAT / cipher downgrade → protocol violation + network integrity
                accumulateWeightedMax(
                    indicators, counts,
                    ThreatScorer.KEY_PROTOCOL_VIOLATION,
                    (result.score / 5.0).coerceAtMost(1.0)
                )
                accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_NETWORK_INTEGRITY, 0.7)
            }

            ThreatType.TRACKING_PATTERN -> {
                // LAC oscillation, rapid reselection → tower + temporal categories
                if (result.details.containsKey("unknown_lac")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.8)
                }
                if (result.details.containsKey("rapid_reselection")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.9)
                }
                if (result.details.containsKey("lac_oscillation")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.85)
                }
                if (result.details.containsKey("short_duration")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.7)
                }
            }

            ThreatType.SILENT_SMS -> {
                // Silent SMS / Type-0 → protocol violation
                accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_PROTOCOL_VIOLATION, 0.6)
            }

            ThreatType.CIPHER_ANOMALY -> {
                // Cipher mode issues → protocol violation + network integrity
                accumulateWeightedMax(
                    indicators, counts,
                    ThreatScorer.KEY_PROTOCOL_VIOLATION,
                    (result.score / 5.0).coerceAtMost(1.0)
                )
                accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_NETWORK_INTEGRITY, 0.8)
            }

            ThreatType.SIGNAL_ANOMALY -> {
                // RF fingerprint mismatch → signal anomaly
                accumulateWeightedMax(
                    indicators, counts,
                    ThreatScorer.KEY_SIGNAL_ANOMALY,
                    (result.score / 5.0).coerceAtMost(1.0)
                )
            }

            ThreatType.NR_ANOMALY -> {
                // 5G / NR-specific anomalies distribute across multiple categories
                if (result.details.keys.any { it.startsWith("nr_unknown_nci") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.9)
                }
                if (result.details.keys.any { it.startsWith("nr_strong_signal") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.85)
                }
                if (result.details.containsKey("nr_missing_neighbors")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.8)
                }
                if (result.details.keys.any { it.contains("downgrade") || it.contains("fallback") }) {
                    accumulateWeightedMax(
                        indicators, counts,
                        ThreatScorer.KEY_NETWORK_INTEGRITY,
                        (result.score / 5.0).coerceAtMost(1.0)
                    )
                }
                if (result.details.keys.any { it.contains("oscillation") || it.contains("rapid_reselection") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.8)
                }
                if (result.details.keys.any { it.startsWith("nr_signal_jump") || it.startsWith("nr_uniform_signals") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.75)
                }
            }

            ThreatType.REGISTRATION_FAILURE -> {
                if (result.details["protocolOnly"] == "true") {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_PROTOCOL_VIOLATION, result.score / 10.0)
                    return
                }
                // Registration / authentication failures from RegistrationFailureDetector.
                // Synch failure (authentication rejection) is near-certain fake tower.
                if (result.details.containsKey("synch_failure") ||
                    result.details.containsKey("auth_reject")) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_PROTOCOL_VIOLATION, 0.95)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_NETWORK_INTEGRITY, 0.9)
                } else {
                    // Generic registration failures (TAU reject, attach reject, etc.)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_PROTOCOL_VIOLATION, 0.6)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_NETWORK_INTEGRITY, 0.5)
                }
            }

            ThreatType.TEMPORAL_ANOMALY -> {
                // Temporal anomalies from TemporalAnomalyDetector.
                if (result.details.containsKey("transient_tower") ||
                    result.details.containsKey("transient_towers")) {
                    // Tower appeared and disappeared - consistent with portable IMSI catcher
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.85)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.9)
                }
                if (result.details.containsKey("cell_cycling_stationary") ||
                    result.details.containsKey("cell_cycling")) {
                    // Rapid cell changes while user is stationary
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.9)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.5)
                }
                if (result.details.containsKey("signal_instability")) {
                    // SDR-quality oscillator instability
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.8)
                }
            }

            ThreatType.KNOWN_TOWER_ANOMALY -> {
                // Behavioral anomaly on a KNOWN tower - the most sophisticated attack.
                // Band / frequency change → protocol violation (towers don't change bands)
                if (result.details.keys.any { it.startsWith("band_change_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_PROTOCOL_VIOLATION, 0.9)
                }
                // Signal anomaly on known tower
                if (result.details.keys.any { it.startsWith("signal_anomaly_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.8)
                }
                // Geographic displacement
                if (result.details.keys.any { it.startsWith("geo_displacement_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_SIGNAL_ANOMALY, 0.85)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.8)
                }
                // Duplicate CID with different PCI - definite clone (very high confidence)
                if (result.details.keys.any { it.startsWith("duplicate_cid_pci_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.95)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_PROTOCOL_VIOLATION, 0.9)
                }
                // Duplicate CID (same PCI) - suspicious clone
                if (result.details.keys.any { it.startsWith("duplicate_cid_") && !it.startsWith("duplicate_cid_pci_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.85)
                }
                // Neighbour list inconsistency
                if (result.details.keys.any { it.startsWith("neighbor_mismatch_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.75)
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TEMPORAL_PATTERN, 0.6)
                }
                // TAC change - very high confidence (real towers don't change TAC)
                if (result.details.keys.any { it.startsWith("tac_change_") }) {
                    accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_TOWER_BEHAVIOR, 0.9)
                }
            }

            ThreatType.COMPOUND_PATTERN -> {
                // Compound patterns are scored at the fusion level and do not
                // feed back into per-category indicators to avoid circular boosting.
            }
        }
    }

    // -----------------------------------------------------------------
    // Weighted-Max accumulation
    // -----------------------------------------------------------------

    /**
     * Accumulate a category value using weighted-max:
     * - Base = 80% of the highest value seen for this category
     * - Bonus = 20% of the new value for each additional confirming detector
     * - Capped at 1.0
     *
     * This means: 1 detector at 0.8 = 0.8,
     * but 3 detectors at 0.8 = max(0.8) + 2 × (0.2 × 0.8) = 0.8 + 0.32 = 1.0 (capped)
     *
     * More precisely: result = max_value + (count - 1) * CONFIRMATION_BONUS * new_value
     * where CONFIRMATION_BONUS = 0.20.
     */
    private fun accumulateWeightedMax(
        map: MutableMap<String, Double>,
        counts: MutableMap<String, Int>,
        key: String,
        value: Double
    ) {
        val currentMax = map[key] ?: 0.0
        val currentCount = counts[key] ?: 0
        val newCount = currentCount + 1
        counts[key] = newCount

        if (value >= currentMax) {
            // New value is the new max; previous contributors become bonus
            val bonus = currentCount * CONFIRMATION_BONUS * currentMax
            map[key] = (value + bonus).coerceAtMost(1.0)
        } else {
            // Existing max stays; this is an additional confirming detector
            val bonus = CONFIRMATION_BONUS * value
            map[key] = (currentMax + bonus).coerceAtMost(1.0)
        }
    }

    // -----------------------------------------------------------------
    // Environmental Context
    // -----------------------------------------------------------------

    /**
     * Populate the environmental context category based on observable factors.
     *
     * - Urban area (many cells visible) + 2G serving = very suspicious
     * - Rural area (1-2 cells) + 2G serving = more normal
     * - Moving + cell changes = expected (reduce temporal concern)
     * - Stationary + cell changes = suspicious (boost temporal concern)
     */
    private fun computeEnvironmentalContext(
        cells: List<CellTower>,
        isMoving: Boolean?,
        speed: Double?,
        indicators: MutableMap<String, Double>,
        counts: MutableMap<String, Int>
    ) {
        if (cells.isEmpty()) return

        var envScore = 0.0

        // --- Urban density vs RAT analysis ---
        val visibleCellCount = cells.size
        val servingCell = cells.singleOrNull { it.isRegistered }
        val isServing2G = servingCell?.networkType in setOf(NetworkType.GSM, NetworkType.CDMA)
        val isUrban = visibleCellCount >= 5 // 5+ visible cells suggests dense urban area

        if (isServing2G) {
            if (isUrban) {
                // Urban area with 2G serving - very suspicious. In dense areas carriers
                // maintain strong 4G/5G coverage; 2G serving likely means forced downgrade.
                envScore = maxOf(envScore, 0.8)
            } else if (visibleCellCount <= 2) {
                // Rural area with 2G - could be legitimate sparse coverage.
                // Slight negative adjustment: reduce temporal/tower scores if present.
                envScore = maxOf(envScore, 0.15)
            } else {
                // Suburban: moderate suspicion for 2G
                envScore = maxOf(envScore, 0.45)
            }
        }

        // --- Motion state adjustments ---
        if (isMoving != null) {
            val hasTemporalIndicators = (indicators[ThreatScorer.KEY_TEMPORAL_PATTERN] ?: 0.0) > 0.0
            val hasTowerChanges = (indicators[ThreatScorer.KEY_TOWER_BEHAVIOR] ?: 0.0) > 0.0

            if (isMoving) {
                // Moving: cell changes and tower behavior shifts are expected.
                // Reduce temporal pattern and tower behavior indicators.
                val movingReduction = when {
                    speed != null && speed > 10.0 -> 0.4  // Driving speed - significant reduction
                    speed != null && speed > 2.0  -> 0.2  // Walking speed - moderate reduction
                    else -> 0.15                           // Moving but unknown speed
                }
                if (hasTemporalIndicators) {
                    val current = indicators[ThreatScorer.KEY_TEMPORAL_PATTERN] ?: 0.0
                    indicators[ThreatScorer.KEY_TEMPORAL_PATTERN] =
                        (current - movingReduction).coerceAtLeast(0.0)
                }
                // Don't boost environmental score for motion - motion is normal
            } else {
                // Stationary: cell changes are suspicious.
                if (hasTemporalIndicators || hasTowerChanges) {
                    envScore = maxOf(envScore, 0.6)
                }
            }
        }

        if (envScore > 0.0) {
            accumulateWeightedMax(indicators, counts, ThreatScorer.KEY_ENVIRONMENTAL, envScore)
        }
    }

    // -----------------------------------------------------------------
    // Fusion: Compound Attack Pattern Detection
    // -----------------------------------------------------------------

    /**
     * Detect compound attack patterns from the combination of individual
     * detector results. Returns a list of matched patterns.
     *
     * These patterns are derived from documented real-world IMSI catcher
     * deployments and published detection research:
     *
     * - Classic Stingray: textbook IMSI catcher from FBI/DHS case studies
     * - Silent Interception: evil-twin tower spoofing a real cell
     * - Tracking-Only: identity harvesting without call interception
     * - Mobile IMSI Catcher: vehicle/drone-mounted transient device
     */
    private fun detectCompoundPatterns(results: List<DetectionResult>): List<ThreatScorer.CompoundPattern> {
        val byType = results.filter { it.score > 0 && it.details["protocolOnly"] != "true" }
            .groupBy { it.threatType }
        fun event(type: ThreatType) = byType[type]?.firstOrNull()
        val cipher = event(ThreatType.CIPHER_ANOMALY)?.takeIf {
            it.details["cipherConfirmed"] == "true" || it.details.containsKey("cipher_algorithm")
        }
        val reg = event(ThreatType.REGISTRATION_FAILURE)?.takeIf { it.details["observedFailure"] == "true" }
        val fake = event(ThreatType.FAKE_BTS)
        val downgrade = event(ThreatType.NETWORK_DOWNGRADE)
        val tracking = event(ThreatType.TRACKING_PATTERN)
        val temporal = event(ThreatType.TEMPORAL_ANOMALY)?.takeIf { it.details.containsKey("transient_towers") }
        val signal = event(ThreatType.SIGNAL_ANOMALY) ?: fake?.takeIf { f -> f.details.keys.any { it.startsWith("strong_signal_") } }
        val patterns = mutableListOf<ThreatScorer.CompoundPattern>()
        fun add(name: String, confidence: Double, description: String, vararg sources: DetectionResult?) {
            val independent = sources.filterNotNull().distinctBy { it.details["lineageId"] ?: it.threatType.name }
            if (independent.size >= 2) patterns.add(ThreatScorer.CompoundPattern(name, confidence, description,
                independent.map { it.threatType.name }))
        }
        if (fake != null && downgrade != null && fake.details.keys.any { it.startsWith("unknown_cid_") } &&
            (fake.details.containsKey("missing_neighbors") || signal != null)) {
            add("Classic Stingray", 0.8, "Tower anomaly coincident with a serving network downgrade.", fake, downgrade)
        }
        if (cipher != null) add("Silent Interception", 0.75,
            "Weak cipher with independent radio evidence. Interception is not confirmed.", cipher, reg, signal)
        if (cipher == null && downgrade == null) add("Tracking-Only", 0.75,
            "Registration failures and unusual reselection. No direct evidence of identity requests.", reg, tracking)
        if (temporal != null) add("Mobile IMSI Catcher", 0.65,
            "Transient cell with additional anomalies. Source unknown.", temporal, signal, fake,
            tracking?.takeIf { it.details.containsKey("short_duration") })
        return patterns
    }

    companion object {
        /**
         * Bonus multiplier for each additional confirming detector per category.
         * With CONFIRMATION_BONUS = 0.20:
         *   1 detector at 0.8 → score = 0.80
         *   2 detectors at 0.8 → score = 0.80 + 0.20 × 0.80 = 0.96
         *   3 detectors at 0.8 → capped at 1.0
         */
        private const val CONFIRMATION_BONUS = 0.20
    }
}
