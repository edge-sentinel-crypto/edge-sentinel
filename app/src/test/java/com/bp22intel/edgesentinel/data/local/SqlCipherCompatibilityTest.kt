package com.bp22intel.edgesentinel.data.local

import androidx.room.RoomDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import org.junit.Assert.assertSame
import org.junit.Test

class SqlCipherCompatibilityTest {
    @Test fun roomBuilderAcceptsSqlCipherFactory() {
        // JVM linkage only. Opening an actual encrypted file requires Android JNI.
        val factory: SupportSQLiteOpenHelper.Factory = SupportOpenHelperFactory(ByteArray(32))
        val builder = RoomDatabase.Builder::class.java
        val method = builder.getMethod("openHelperFactory", SupportSQLiteOpenHelper.Factory::class.java)
        assertSame(builder, method.returnType)
        assertSame(SupportOpenHelperFactory::class.java, factory.javaClass)
    }
}
