package com.bp22intel.edgesentinel.ui.map

import java.io.File
import android.database.sqlite.SQLiteDatabase
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.osmdroid.tileprovider.modules.OfflineTileProvider
import org.osmdroid.tileprovider.modules.MBTilesFileArchive
import org.osmdroid.tileprovider.util.SimpleRegisterReceiver
import com.bp22intel.edgesentinel.service.FieldPolicy
import com.bp22intel.edgesentinel.data.WipeInProgress
import android.content.Context
import android.graphics.Canvas
import android.graphics.ColorFilter
import org.osmdroid.config.Configuration
import org.osmdroid.tileprovider.tilesource.OnlineTileSourceBase
import org.osmdroid.tileprovider.tilesource.XYTileSource
import org.osmdroid.views.MapView
import org.osmdroid.views.Projection
import org.osmdroid.views.overlay.CopyrightOverlay
import org.osmdroid.views.overlay.DefaultOverlayManager
import org.osmdroid.views.overlay.TilesOverlay
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Unique user agent complying with the OpenStreetMap tile usage policy.
 */
const val EDGE_SENTINEL_USER_AGENT = "EdgeSentinel/2.1 (com.bp22intel.edgesentinel)"

private val osmdroidConfigured = AtomicBoolean(false)

/**
 * Safely initializes osmdroid Configuration once before any MapView is constructed.
 */
fun ensureOsmdroidConfigured(context: Context) {
    if (osmdroidConfigured.compareAndSet(false, true)) {
        val appCtx = context.applicationContext
        Configuration.getInstance().load(
            appCtx,
            appCtx.getSharedPreferences("osmdroid", Context.MODE_PRIVATE)
        )
        val base = java.io.File(appCtx.cacheDir, "osmdroid")
        Configuration.getInstance().osmdroidBasePath = base
        Configuration.getInstance().osmdroidTileCache = java.io.File(base, "tiles")
        Configuration.getInstance().userAgentValue = EDGE_SENTINEL_USER_AGENT
    }
}

/**
 * Guards against uninitialized Null Island (0.0, 0.0) or out-of-range coordinates.
 */
fun isValidCoordinate(lat: Double, lon: Double): Boolean {
    return !lat.isNaN() && !lon.isNaN() &&
        !(lat == 0.0 && lon == 0.0) &&
        lat in -90.0..90.0 && lon in -180.0..180.0
}

/**
 * Standard OpenStreetMap tile source (min zoom 0, max zoom 19, 256px PNGs).
 * No API key required.
 */
val OPEN_STREET_MAP_TILE_SOURCE: OnlineTileSourceBase = object : XYTileSource(
    "OpenStreetMap",
    0,
    19,
    256,
    ".png",
    arrayOf("https://tile.openstreetmap.org/"),
    "© OpenStreetMap contributors"
) {
    override fun getTileURLString(index: Long): String =
        if (OfflineMbtilesManager.blockOnline()) "" else super.getTileURLString(index)
}

/**
 * OverlayManager that maintains the OpenStreetMap attribution overlay even if
 * map overlays are dynamically cleared and updated.
 */
class EdgeSentinelOverlayManager(
    tilesOverlay: TilesOverlay,
    val copyrightOverlay: CopyrightOverlay
) : DefaultOverlayManager(tilesOverlay) {
    override fun onDraw(c: Canvas, osmv: MapView) {
        super.onDraw(c, osmv)
        if (!overlays().contains(copyrightOverlay)) {
            copyrightOverlay.draw(c, osmv, false)
        }
    }

    override fun onDraw(c: Canvas, pProjection: Projection) {
        super.onDraw(c, pProjection)
        if (!overlays().contains(copyrightOverlay)) {
            copyrightOverlay.draw(c, pProjection)
        }
    }
}

/**
 * Configures the MapView with OpenStreetMap standard tiles inverted for dark theme,
 * sets the required user agent, and adds the copyright attribution overlay.
 */
fun MapView.applyEdgeSentinelMapStyle() {
    Configuration.getInstance().userAgentValue = EDGE_SENTINEL_USER_AGENT
    OfflineMbtilesManager.attach(this)
    overlayManager.tilesOverlay.setColorFilter(TilesOverlay.INVERT_COLORS)

    val copyright = CopyrightOverlay(context).apply {
        setCopyrightNotice(OfflineMbtilesManager.pack.value?.attribution ?: "© OpenStreetMap contributors")
        setTextColor(0xAAFFFFFF.toInt())
        setTextSize(10)
        setAlignBottom(true)
        setAlignRight(true)
    }

    val currentTilesOverlay = overlayManager.tilesOverlay
    if (overlayManager !is EdgeSentinelOverlayManager) {
        val customManager = EdgeSentinelOverlayManager(currentTilesOverlay, copyright)
        for (overlay in overlayManager.overlays()) {
            customManager.add(overlay)
        }
        overlayManager = customManager
    }
    if (!overlays.contains(copyright)) {
        overlays.add(copyright)
    }
}

/** Imported raster TMS packs are copied, never bulk-downloaded. A missing active file stays offline. */
object OfflineMbtilesManager {
    data class Pack(val description: String, val attribution: String, val min: Int, val max: Int)
    val pack = MutableStateFlow<Pack?>(null)
    private val maps = java.util.WeakHashMap<MapView, Unit>()
    private val lock = Mutex()
    private fun file(context: Context) = File(context.filesDir, "osmdroid/field.mbtiles")
    private fun prefs(context: Context) = context.getSharedPreferences("field_map", Context.MODE_PRIVATE)
    private const val MAX_BYTES = 1_073_741_824L
    fun blockOnline() = FieldPolicy.quiet.value || pack.value != null || WipeInProgress.isActive
    fun load(context: Context) {
        val p = prefs(context)
        if (p.contains("description") || file(context).exists()) {
            pack.value = Pack(p.getString("description", null) ?: "Offline pack", p.getString("credit", null) ?: "Offline map",
                p.getInt("min", 0), p.getInt("max", 19))
            if (!file(context).exists()) unavailable()
        }
    }
    private fun unavailable() { pack.value = Pack("Offline pack unavailable. Reimport or remove.", "Offline", 0, 19) }
    fun attach(map: MapView) {
        maps[map] = Unit
        apply(map)
    }
    fun updateMaps() { maps.keys.toList().forEach { if (it.isAttachedToWindow) apply(it) else it.setUseDataConnection(false) } }
    private fun apply(map: MapView) {
        map.setUseDataConnection(false)
        val current = pack.value
        if (current != null) {
            try {
                val provider = OfflineTileProvider(SimpleRegisterReceiver(map.context), arrayOf(file(map.context)))
                if (provider.archives.singleOrNull() !is MBTilesFileArchive) {
                    provider.detach(); unavailable(); return
                }
                map.setTileProvider(provider)
                map.setUseDataConnection(false)
                map.minZoomLevel = current.min.toDouble()
                map.maxZoomLevel = current.max.toDouble()
            } catch (_: Exception) { unavailable() }
        } else {
            if (map.tileProvider is OfflineTileProvider) map.setTileProvider(org.osmdroid.tileprovider.MapTileProviderBasic(map.context))
            map.setTileSource(OPEN_STREET_MAP_TILE_SOURCE)
            map.minZoomLevel = 0.0
            map.maxZoomLevel = 19.0
            map.setUseDataConnection(!blockOnline())
        }
        map.overlayManager.tilesOverlay.setColorFilter(TilesOverlay.INVERT_COLORS)
        (map.overlayManager as? EdgeSentinelOverlayManager)?.copyrightOverlay?.setCopyrightNotice(
            current?.attribution ?: "© OpenStreetMap contributors")
        map.invalidate()
    }
    fun remove(context: Context) {
        if (lock.isLocked) return
        val f = file(context)
        if (f.exists() && !f.delete()) { unavailable(); return }
        prefs(context).edit().clear().apply()
        pack.value = null
        updateMaps()
    }
    suspend fun install(context: Context, uri: android.net.Uri) = lock.withLock {
        withContext(Dispatchers.IO) {
            WipeInProgress.access {
                require(uri.scheme == "content")
                val dest = file(context)
                val dir = requireNotNull(dest.parentFile).apply { mkdirs() }
                val temp = File.createTempFile("pack", ".tmp", dir)
                try {
                    requireNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                        temp.outputStream().use { output ->
                            val buffer = ByteArray(65536)
                            var total = 0L
                            while (true) {
                                currentCoroutineContext().ensureActive()
                                val n = input.read(buffer)
                                if (n < 0) break
                                total += n
                                require(n > 0 && total <= MAX_BYTES && dir.usableSpace > 16_777_216L)
                                output.write(buffer, 0, n)
                            }
                            output.fd.sync()
                        }
                    }
                    val result = validate(temp)
                    currentCoroutineContext().ensureActive()
                    WipeInProgress.checkNotActive()
                    android.system.Os.rename(temp.path, dest.path)
                    pack.value = result
                    prefs(context).edit().putString("description", result.description).putString("credit", result.attribution)
                        .putInt("min", result.min).putInt("max", result.max).commit()
                } finally { temp.delete() }
            }
        }
        updateMaps()
    }
    private fun validate(f: File): Pack = SQLiteDatabase.openDatabase(f.path, null, SQLiteDatabase.OPEN_READONLY or
        SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
        fun scalar(sql: String) = db.rawQuery(sql, null).use { require(it.moveToFirst()); it.getString(0) }
        require(scalar("PRAGMA quick_check(1)") == "ok")
        require(scalar("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('tiles','metadata') AND sql NOT LIKE 'CREATE VIRTUAL%'") == "2")
        val meta = mutableMapOf<String, String>()
        db.rawQuery("SELECT substr(name,1,64),substr(value,1,512) FROM metadata LIMIT 129", null).use { c ->
            require(c.count <= 128)
            while (c.moveToNext()) require(meta.put(c.getString(0), c.getString(1)) == null)
        }
        require(meta["format"] in setOf("png", "jpg", "jpeg", "webp") && (meta["scheme"] ?: "tms") == "tms")
        val b = meta.getValue("bounds").split(',').map { it.trim().toDouble() }
        require(b.size == 4 && b[0] in -180.0..180.0 && b[2] in -180.0..180.0 && b[0] < b[2] &&
            b[1] in -90.0..90.0 && b[3] in -90.0..90.0 && b[1] < b[3])
        require(scalar("""SELECT NOT EXISTS(SELECT 1 FROM tiles WHERE typeof(zoom_level)!='integer' OR
            typeof(tile_column)!='integer' OR typeof(tile_row)!='integer' OR typeof(tile_data)!='blob' OR
            zoom_level NOT BETWEEN 0 AND 22 OR tile_column NOT BETWEEN 0 AND (1 << zoom_level)-1 OR
            tile_row NOT BETWEEN 0 AND (1 << zoom_level)-1 OR length(tile_data) NOT BETWEEN 16 AND 1048576)""") == "1")
        val min = scalar("SELECT min(zoom_level) FROM tiles").toInt()
        val max = scalar("SELECT max(zoom_level) FROM tiles").toInt()
        require((meta["minzoom"]?.toInt() ?: min) == min && (meta["maxzoom"]?.toInt() ?: max) == max)
        db.rawQuery("SELECT tile_data FROM tiles LIMIT 4", null).use { c ->
            require(c.count > 0)
            while (c.moveToNext()) {
                val bytes = c.getBlob(0)
                val options = android.graphics.BitmapFactory.Options().apply { inJustDecodeBounds = true }
                android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
                require(options.outWidth in 1..1024 && options.outHeight == options.outWidth &&
                    options.outMimeType in setOf("image/jpeg", "image/png", "image/webp"))
            }
        }
        val credit = (meta["attribution"] ?: meta["name"] ?: "Offline pack").replace(Regex("<[^>]*>"), "").take(160)
        Pack("Offline raster z$min-$max | ${b.joinToString()} | $credit", credit, min, max)
    }
}
