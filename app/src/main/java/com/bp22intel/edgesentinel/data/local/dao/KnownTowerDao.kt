package com.bp22intel.edgesentinel.data.local.dao

import androidx.room.*
import com.bp22intel.edgesentinel.data.local.entity.KnownTowerEntity
import com.bp22intel.edgesentinel.data.local.entity.TowerGenerationEntity
import com.bp22intel.edgesentinel.data.local.entity.TowerSequence
import kotlinx.coroutines.flow.Flow

data class CountryTowerCount(val mcc: Int, val towerCount: Int)

private const val ACTIVE = "SELECT t.* FROM known_towers t JOIN tower_generations g ON g.mcc=t.mcc AND g.generationId=t.generationId "
private const val LOOKUP = ACTIVE + "WHERE t.mcc=:mcc AND t.mnc=:mnc AND t.lac=:lac AND t.cid=:cid AND t.radio=:radio LIMIT 1"

@Dao
interface KnownTowerDao {
    @Query(LOOKUP)
    suspend fun findTower(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): KnownTowerEntity?

    @Query(LOOKUP)
    fun observeTower(mcc: Int, mnc: Int, lac: Int, cid: Long, radio: String): Flow<KnownTowerEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertTowers(towers: List<KnownTowerEntity>)

    @Insert
    suspend fun allocate(sequence: TowerSequence): Long

    @Query("SELECT * FROM tower_generations")
    suspend fun generations(): List<TowerGenerationEntity>

    @Query("SELECT mcc, COUNT(*) AS towerCount FROM known_towers WHERE generationId=:generationId GROUP BY mcc")
    suspend fun stagedCounts(generationId: Long): List<CountryTowerCount>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun activate(rows: List<TowerGenerationEntity>)

    @Query("UPDATE tower_generations SET partial=1 WHERE mcc IN (:mccs)")
    suspend fun markPartial(mccs: List<Int>)

    @Query("DELETE FROM known_towers WHERE generationId=:generationId AND generationId NOT IN (SELECT generationId FROM tower_generations)")
    suspend fun discard(generationId: Long)

    @Query("DELETE FROM known_towers WHERE id IN (SELECT t.id FROM known_towers t WHERE t.generationId NOT IN (SELECT generationId FROM tower_generations UNION SELECT previousId FROM tower_generations WHERE previousId IS NOT NULL) LIMIT 10000)")
    suspend fun collectOrphans(): Int

    @Query("SELECT COALESCE(SUM(uniqueRows),0) FROM tower_generations")
    suspend fun getTowerCount(): Int

    @Query("SELECT COALESCE(SUM(uniqueRows),0) FROM tower_generations WHERE mcc=:mcc")
    suspend fun getTowerCountByCountry(mcc: Int): Int

    @Query("SELECT COALESCE(SUM(uniqueRows),0) FROM tower_generations WHERE mcc IN (:mccs)")
    suspend fun getTowerCountByCountries(mccs: List<Int>): Int

    @Query("DELETE FROM tower_generations WHERE mcc=:mcc")
    suspend fun deleteTowersByCountry(mcc: Int)

    @Query("DELETE FROM tower_generations WHERE mcc IN (:mccs)")
    suspend fun deleteTowersByCountries(mccs: List<Int>)

    @Query("DELETE FROM known_towers WHERE mcc IN (:mccs) AND generationId != :generationId")
    suspend fun deleteStaleTowers(mccs: List<Int>, generationId: Long): Int

    @Query("SELECT mcc FROM tower_generations ORDER BY mcc")
    suspend fun getInstalledCountries(): List<Int>

    suspend fun getInstalledMccs(): List<Int> = getInstalledCountries()

    @Query("SELECT mcc, uniqueRows AS towerCount FROM tower_generations ORDER BY mcc")
    suspend fun getTowerCountsByCountry(): List<CountryTowerCount>

    @Query(ACTIVE + "WHERE t.latitude BETWEEN :minLat AND :maxLat AND t.longitude BETWEEN :minLng AND :maxLng ORDER BY t.samples DESC LIMIT :limit")
    suspend fun findTowersInArea(minLat: Double, maxLat: Double, minLng: Double, maxLng: Double, limit: Int = 500): List<KnownTowerEntity>
}
