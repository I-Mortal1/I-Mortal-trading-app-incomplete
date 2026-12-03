package com.imortal.auth

import android.database.sqlite.SQLiteDatabase
import android.database.Cursor

/** Public Android API subset only. No hidden connection pointer/reflection.
 * Native db_config/limit parity needs a reviewed native database composition. */
internal object NativeSqliteConnectionPolicy {
    fun apply(db: SQLiteDatabase) {
        requireInteger(db, "PRAGMA busy_timeout=1000", 1000)
        requireInteger(db, "PRAGMA busy_timeout", 1000)
        db.rawQuery("PRAGMA journal_mode=DELETE", null).use {
            check(it.columnCount == 1 && it.moveToFirst() && it.getType(0) == Cursor.FIELD_TYPE_STRING &&
                it.getString(0) == "delete" && !it.moveToNext())
        }
        requireInteger(db, "SELECT sqlite_compileoption_used('TEMP_STORE=0')", 0)
        for ((name, value) in listOf("trusted_schema" to 0, "writable_schema" to 0,
            "recursive_triggers" to 0, "cell_size_check" to 1, "temp_store" to 2,
            "synchronous" to 3, "secure_delete" to 1)) {
            // Fixed internal identifiers; never supplied by browser/model input.
            db.execSQL("PRAGMA $name=$value")
            requireInteger(db, "PRAGMA $name", value)
        }
    }
    fun verifyStoreVersion(db: SQLiteDatabase) {
        requireInteger(db, "PRAGMA user_version", 3)
    }
    private fun requireInteger(db: SQLiteDatabase, sql: String, expected: Int) {
        db.rawQuery(sql, null).use {
            check(it.columnCount == 1 && it.moveToFirst() && it.getType(0) == Cursor.FIELD_TYPE_INTEGER &&
                it.getLong(0) == expected.toLong() && !it.moveToNext())
        }
    }
}
