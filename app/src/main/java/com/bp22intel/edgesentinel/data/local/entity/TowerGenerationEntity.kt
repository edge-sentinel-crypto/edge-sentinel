package com.bp22intel.edgesentinel.data.local.entity

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "tower_sequence")
data class TowerSequence(@PrimaryKey(autoGenerate = true) val id: Long = 0)

/** Only these pointers make a generation visible. Publication replaces all affected MCCs together. */
@Entity(tableName = "tower_generations")
data class TowerGenerationEntity(
    @PrimaryKey val mcc: Int,
    val generationId: Long,
    val accepted: Int,
    val rejected: Int,
    val uniqueRows: Int,
    val dataDate: String?,
    val source: String,
    val digest: String?,
    val packVersion: Long,
    val partial: Boolean = false,
    val previousId: Long? = null,
    val previousDate: String? = null
)
