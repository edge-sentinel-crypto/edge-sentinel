package com.bp22intel.edgesentinel.data.local

import android.content.Context
import android.system.Os
import android.system.OsConstants
import androidx.sqlite.db.SupportSQLiteOpenHelper
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64

/** Only the lazy Room helper's first real open performs IO. No plaintext fallback. */
object SqlCipherMigrator {
    private const val DB = "edge_sentinel.db"
    private val magic = "SQLite format 3\u0000".toByteArray()
    private val suffixes = listOf("-journal", "-wal", "-shm")

    fun factory(context: Context) = SupportSQLiteOpenHelper.Factory { config ->
        object : SupportSQLiteOpenHelper {
            private var wal = false
            private var owner: SupportSQLiteOpenHelper? = null
            @Synchronized private fun open(): SupportSQLiteOpenHelper {
                owner?.let { return it }
                val password = prepare(context)
                return SupportOpenHelperFactory(password, null, wal).create(config).also { owner = it }
            }
            override val databaseName get() = config.name
            override val writableDatabase get() = open().writableDatabase
            override val readableDatabase get() = open().readableDatabase
            @Synchronized override fun setWriteAheadLoggingEnabled(enabled: Boolean) {
                wal = enabled
                owner?.setWriteAheadLoggingEnabled(enabled)
            }
            @Synchronized override fun close() { owner?.close(); owner = null }
        }
    }

    internal fun plaintext(file: File): Boolean = file.isFile && file.length() >= magic.size &&
        file.inputStream().use { stream -> ByteArray(magic.size).also { java.io.DataInputStream(stream).readFully(it) }.contentEquals(magic) }

    private fun syncDirectory(dir: File) {
        val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
        try { Os.fsync(fd) } finally { Os.close(fd) }
    }

    private fun open(file: File, password: ByteArray) = SQLiteDatabase.openDatabase(
        file.path, password, null, SQLiteDatabase.OPEN_READWRITE, { _, error -> throw error }, null)

    private fun SQLiteDatabase.scalar(sql: String): Long = rawQuery(sql, emptyArray<String>()).use {
        check(it.moveToFirst()); it.getLong(0)
    }

    private fun SQLiteDatabase.counts(): Map<String, Long> {
        val tables = mutableListOf<String>()
        rawQuery("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'android_metadata'", emptyArray<String>()).use {
            while (it.moveToNext()) tables.add(it.getString(0))
        }
        return tables.associateWith { table ->
            check(table.matches(Regex("[A-Za-z0-9_]+")))
            scalar("SELECT COUNT(*) FROM `$table`")
        }
    }

    private fun prepare(context: Context): ByteArray {
        System.loadLibrary("sqlcipher")
        val db = context.getDatabasePath(DB)
        val dir = requireNotNull(db.parentFile).apply { mkdirs() }
        val marker = File(dir, "$DB.cutover")
        val stage = File(dir, "$DB.encrypted")
        val legacy = plaintext(db)
        check(db.exists() || (!marker.exists() && !stage.exists() && suffixes.none { File(db.path + it).exists() }))
        val secret = SqlCipherKeyManager.load(context, legacy || !db.exists())
        // Printable encoding avoids NUL and text conversion differences between ATTACH and sqlite3_key.
        val password = try { Base64.getEncoder().encode(secret) } finally { secret.fill(0) }
        if (!db.exists()) return password
        if (legacy) {
            // Before rename the original is authoritative. After rename only the encrypted file exists.
            marker.outputStream().use { it.write(1); it.fd.sync() }
            syncDirectory(dir)
            (suffixes + "").forEach { Files.deleteIfExists(File(stage.path + it).toPath()) }
            val version: Int
            val counts: Map<String, Long>
            open(db, byteArrayOf()).use { plain ->
                check(plain.scalar("PRAGMA wal_checkpoint(TRUNCATE)") == 0L)
                plain.rawQuery("PRAGMA journal_mode=DELETE", emptyArray<String>()).use {
                    check(it.moveToFirst() && it.getString(0).equals("delete", true))
                }
                version = plain.version
                check(version in 1..12)
                // Keep the old schema (needed for migrations), not hundreds of MB of replaceable rows.
                if (version in 3..11) plain.execSQL("DELETE FROM known_towers")
                counts = plain.counts()
                plain.execSQL("ATTACH DATABASE ? AS encrypted KEY ?", arrayOf(stage.path, String(password, Charsets.US_ASCII)))
                plain.rawQuery("SELECT sqlcipher_export('encrypted')", emptyArray<String>()).use { check(it.moveToFirst()) }
                plain.execSQL("PRAGMA encrypted.user_version=$version")
                plain.execSQL("DETACH DATABASE encrypted")
            }
            check(stage.isFile && !plaintext(stage))
            open(stage, password).use { encrypted ->
                check(encrypted.version == version && encrypted.counts() == counts)
                encrypted.rawQuery("PRAGMA cipher_integrity_check", emptyArray<String>()).use { check(!it.moveToFirst()) }
                encrypted.rawQuery("PRAGMA integrity_check", emptyArray<String>()).use {
                    check(it.moveToFirst() && it.getString(0) == "ok" && !it.moveToNext())
                }
                check(encrypted.scalar("PRAGMA wal_checkpoint(TRUNCATE)") == 0L)
            }
            RandomAccessFile(stage, "rw").use { it.fd.sync() }
            suffixes.forEach { suffix ->
                Files.deleteIfExists(File(db.path + suffix).toPath())
                Files.deleteIfExists(File(stage.path + suffix).toPath())
            }
            Files.move(stage.toPath(), db.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            syncDirectory(dir)
        }
        // Probe without a destructive default corruption handler even on a non-migration open.
        check(db.length() > 0 && !plaintext(db))
        open(db, password).use { it.scalar("SELECT count(*) FROM sqlite_master") }
        if (marker.exists()) {
            Files.delete(marker.toPath())
            syncDirectory(dir)
        }
        return password
    }
}
