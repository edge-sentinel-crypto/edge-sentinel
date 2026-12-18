package com.bp22intel.edgesentinel.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import com.bp22intel.edgesentinel.data.local.dao.KnownTowerDao
import com.bp22intel.edgesentinel.data.local.entity.*

@Database(entities = [KnownTowerEntity::class, TowerGenerationEntity::class, TowerSequence::class],
    version = 1, exportSchema = true)
abstract class KnownTowerDatabase : RoomDatabase() {
    abstract fun knownTowerDao(): KnownTowerDao
}
