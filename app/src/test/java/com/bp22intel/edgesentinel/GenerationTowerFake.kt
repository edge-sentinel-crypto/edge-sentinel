package com.bp22intel.edgesentinel

import com.bp22intel.edgesentinel.data.local.dao.CountryTowerCount
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.data.local.entity.KnownTowerEntity
import com.bp22intel.edgesentinel.data.local.entity.TowerGenerationEntity
import com.bp22intel.edgesentinel.data.local.entity.TowerSequence
import kotlinx.coroutines.flow.flowOf

open class GenerationTowerFake(private val throwOnInsert: RuntimeException? = null) : KnownTowerDao {
    val towers = mutableListOf<KnownTowerEntity>()
    private val metadata = mutableMapOf<Int, TowerGenerationEntity>()
    private var sequence = 0L
    var insertCalls = 0
    var deleteStaleTowersCalledWith: List<Int>? = null
    var deleteTowersByCountriesCalledWith: List<Int>? = null
    private fun visible() = towers.filter { (metadata[it.mcc]?.generationId ?: 0) == it.generationId }
    override suspend fun allocate(sequence: TowerSequence) = ++this.sequence
    override suspend fun generations() = metadata.values.toList()
    override suspend fun stagedCounts(generationId: Long) = towers.filter { it.generationId == generationId }
        .groupBy { it.mcc }.map { CountryTowerCount(it.key, it.value.size) }
    override suspend fun activate(rows: List<TowerGenerationEntity>) { rows.forEach { metadata[it.mcc] = it } }
    override suspend fun markPartial(mccs: List<Int>) { mccs.forEach { mcc -> metadata[mcc]?.let { metadata[mcc] = it.copy(partial = true) } } }
    override suspend fun discard(generationId: Long) { towers.removeAll { it.generationId == generationId } }
    override suspend fun collectOrphans() = 0
    override suspend fun findTower(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String) =
        visible().find { it.mcc == mcc && it.mnc == mnc && it.lac == lac && it.cid == cid && it.radio == radio }
    override fun observeTower(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String) =
        flowOf(visible().find { it.mcc == mcc && it.mnc == mnc && it.lac == lac && it.cid == cid && it.radio == radio })
    override suspend fun insertTowers(towers: List<KnownTowerEntity>) {
        insertCalls++
        throwOnInsert?.let { throw it }
        for (tower in towers) {
            this.towers.removeAll { it.generationId == tower.generationId && it.mcc == tower.mcc && it.mnc == tower.mnc &&
                it.lac == tower.lac && it.cid == tower.cid && it.radio == tower.radio }
            this.towers.add(tower)
        }
    }
    override suspend fun getTowerCount() = visible().size
    override suspend fun getTowerCountByCountry(mcc: Int) = visible().count { it.mcc == mcc }
    override suspend fun getTowerCountByCountries(mccs: List<Int>) = visible().count { it.mcc in mccs }
    override suspend fun deleteTowersByCountry(mcc: Int) { metadata.remove(mcc); towers.removeAll { it.mcc == mcc } }
    override suspend fun deleteTowersByCountries(mccs: List<Int>) {
        deleteTowersByCountriesCalledWith = mccs
        mccs.forEach { deleteTowersByCountry(it) }
    }
    override suspend fun deleteStaleTowers(mccs: List<Int>, generationId: Long): Int {
        deleteStaleTowersCalledWith = mccs
        val before = towers.size
        towers.removeAll { it.mcc in mccs && it.generationId != generationId }
        return before - towers.size
    }
    override suspend fun getInstalledCountries() = visible().map { it.mcc }.distinct().sorted()
    override suspend fun getTowerCountsByCountry() = visible().groupBy { it.mcc }.map { CountryTowerCount(it.key, it.value.size) }
    override suspend fun findTowersInArea(minLat: Double, maxLat: Double, minLng: Double, maxLng: Double, limit: Int) =
        visible().filter { it.latitude in minLat..maxLat && it.longitude in minLng..maxLng }.sortedByDescending { it.samples }.take(limit)
}
