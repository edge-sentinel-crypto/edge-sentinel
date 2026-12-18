package com.bp22intel.edgesentinel.mesh

import com.bp22intel.edgesentinel.domain.model.TowerIdentity
import com.bp22intel.edgesentinel.detection.geo.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

class CooperativeLocalizationManager(private val geo: ThreatGeolocation) {
    companion object {
        private val global = MutableStateFlow<List<CooperativeTrilateration>>(emptyList())
        val globalTrilaterations = global.asStateFlow()
    }
    private val samples = linkedMapOf<Pair<TowerIdentity, String>, CooperativeObservation>()
    fun receive(sample: CooperativeObservation) {
        val key = sample.identity to sample.deviceId
        if ((samples[key]?.timestamp ?: 0L) >= sample.timestamp) return
        samples.remove(key)
        samples[key] = sample
        if (samples.size > 100) samples.remove(samples.keys.first())
        geo.addMeshPeerObservation(MeshPeerObservation(sample.latCoarse, sample.lngCoarse, sample.identity.cid,
            sample.rsrp, sample.timestamp, sample.identity, sample.deviceId))
    }
    fun snapshot(now: Long): List<CooperativeTrilateration> {
        samples.entries.removeAll { it.value.timestamp !in (now - 120_000)..(now + 5_000) }
        val result = samples.values.groupBy { it.identity }.map { (identity, observations) ->
            val fit = NonlinearLeastSquares.solve(observations.map { doubleArrayOf(it.latCoarse, it.lngCoarse) }.toTypedArray(),
                observations.map { PropagationModels.okumuraHataDistance(it.rsrp) }.toDoubleArray())
            CooperativeTrilateration(identity, observations, fit?.latitude, fit?.longitude, null)
        }
        global.value = result
        return result
    }
    fun clear() { samples.clear(); global.value = emptyList(); geo.reset() }
}
