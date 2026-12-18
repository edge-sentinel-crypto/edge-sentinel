package com.bp22intel.edgesentinel.travel

import android.content.Context
import android.telephony.TelephonyManager
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

private val Context.travelDataStore by preferencesDataStore(name = "travel_mode")

enum class TravelState { INACTIVE, LEARNING, ACTIVE, EXITING }

data class TripScope(val tripId: String, val entryTimestamp: Long, val exitTimestamp: Long) {
    init { require(tripId.isNotBlank() && entryTimestamp > 0 && exitTimestamp >= entryTimestamp) { "Invalid trip scope" } }
}

data class TravelModeState(
    val state: TravelState = TravelState.INACTIVE,
    val currentCountryCode: String? = null,
    val currentCountryName: String? = null,
    val entryTimestamp: Long = 0L,
    val sensitivityMultiplier: Float = 1.0f,
    val threatProfile: CountryThreatProfile? = null,
    val tripId: String? = null,
    val exitTimestamp: Long? = null
) {
    fun scope(now: Long = System.currentTimeMillis()): TripScope? {
        val id = tripId?.takeIf { it.isNotBlank() } ?: return null
        val end = exitTimestamp ?: now.takeIf { state != TravelState.INACTIVE } ?: return null
        return if (entryTimestamp > 0 && end >= entryTimestamp) TripScope(id, entryTimestamp, end) else null
    }
}

class TravelMode internal constructor(private val context: Context, private val store: DataStore<Preferences>) {
    constructor(context: Context) : this(context, context.travelDataStore)

    companion object {
        private val STATE = stringPreferencesKey("travel_state")
        private val COUNTRY = stringPreferencesKey("country_code")
        private val ENTRY = longPreferencesKey("entry_timestamp")
        private val EXIT = longPreferencesKey("exit_timestamp")
        private val ID = stringPreferencesKey("trip_id")
        private const val DAY = 86_400_000L
        private val lock = Mutex()

        suspend fun selectedTrip(context: Context): TripScope? = read(context.travelDataStore).scope()
        suspend fun active(context: Context) = read(context.travelDataStore).state != TravelState.INACTIVE

        private suspend fun read(store: DataStore<Preferences>): TravelModeState {
            val prefs = store.data.first()
            val state = TravelState.entries.firstOrNull { it.name == prefs[STATE] } ?: TravelState.INACTIVE
            return TravelModeState(state, prefs[COUNTRY], entryTimestamp = prefs[ENTRY] ?: 0,
                tripId = prefs[ID], exitTimestamp = prefs[EXIT])
        }
    }

    private val _state = MutableStateFlow(TravelModeState())
    val state = _state.asStateFlow()
    val isActive = state.map { it.state != TravelState.INACTIVE }

    suspend fun initialize() = lock.withLock {
        val saved = read(store)
        if (saved.state == TravelState.INACTIVE) _state.value = saved else {
            val id = saved.tripId ?: UUID.randomUUID().toString()
            save(refresh(saved.copy(tripId = id), detectCountry()))
        }
    }

    suspend fun activate(countryCode: String? = null) = lock.withLock {
        val current = read(store)
        val trip = if (current.state != TravelState.INACTIVE) current else TravelModeState(
            state = TravelState.LEARNING, entryTimestamp = System.currentTimeMillis(), tripId = UUID.randomUUID().toString())
        save(refresh(trip, countryCode ?: detectCountry()))
    }

    suspend fun deactivate() = confirmExit()

    suspend fun confirmExit() = lock.withLock {
        val current = read(store)
        if (current.state != TravelState.INACTIVE) {
            save(TravelModeState(entryTimestamp = current.entryTimestamp, tripId = current.tripId,
                exitTimestamp = System.currentTimeMillis()))
        } else _state.value = current
    }

    suspend fun forget(scope: TripScope) = lock.withLock {
        store.edit { prefs ->
            check(prefs[ID] == scope.tripId) { "Trip changed during wipe" }
            prefs.clear()
        }
        _state.value = TravelModeState()
    }

    suspend fun onSimChanged(mcc: String) = updateState(CountryThreatProfiles.mccToCountryCode(mcc))

    suspend fun updateState(country: String? = detectCountry()) = lock.withLock {
        val current = read(store)
        if (current.state != TravelState.INACTIVE) save(refresh(current, country))
    }

    private fun detectCountry(): String? = runCatching {
        (context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager)?.networkCountryIso
            ?.uppercase()?.takeIf { it.length == 2 }
    }.getOrNull()

    private fun refresh(trip: TravelModeState, country: String?): TravelModeState {
        val duration = System.currentTimeMillis() - trip.entryTimestamp
        val profile = country?.let(CountryThreatProfiles::getProfile)
        return trip.copy(state = if (duration >= DAY) TravelState.ACTIVE else TravelState.LEARNING,
            currentCountryCode = country, currentCountryName = profile?.countryName ?: country,
            threatProfile = profile, sensitivityMultiplier = 1.5f - 0.5f * (duration.toFloat() / DAY).coerceIn(0f, 1f))
    }

    private suspend fun save(value: TravelModeState) {
        store.edit { prefs ->
            prefs[STATE] = value.state.name
            prefs[ENTRY] = value.entryTimestamp
            prefs[ID] = requireNotNull(value.tripId)
            if (value.currentCountryCode == null) prefs.remove(COUNTRY) else prefs[COUNTRY] = value.currentCountryCode
            if (value.exitTimestamp == null) prefs.remove(EXIT) else prefs[EXIT] = value.exitTimestamp
        }
        _state.value = value
    }
}
