package com.imortal.auth
import android.database.sqlite.SQLiteDatabase
import android.database.Cursor

/** I_Mortal exact session schema; not native db_config or hardware acceptance. */
internal object NativeSqliteSchemaPolicy {
    private val tables = mapOf(
        "metadata" to "CREATE TABLE metadata(id INTEGER PRIMARY KEY CHECK(id=1),profile TEXT NOT NULL,generation INTEGER NOT NULL)",
        "credential" to "CREATE TABLE credential(id INTEGER PRIMARY KEY CHECK(id=1),stage TEXT NOT NULL,request TEXT NOT NULL,envelope TEXT NOT NULL,ciphertext BLOB NOT NULL,ciphertext_digest TEXT NOT NULL,activation BLOB,activation_signature BLOB,activation_digest TEXT)",
        "replacement" to "CREATE TABLE replacement(id INTEGER PRIMARY KEY CHECK(id=1),base_generation INTEGER NOT NULL,stage TEXT NOT NULL CHECK(stage IN ('pending','ack-preparing','ack-prepared')),base_request TEXT NOT NULL,base_envelope TEXT NOT NULL,base_ciphertext_digest TEXT NOT NULL,request TEXT NOT NULL,envelope TEXT NOT NULL,ciphertext BLOB NOT NULL,ciphertext_digest TEXT NOT NULL)"
    )
    internal fun create(db: SQLiteDatabase) { for (sql in tables.values) db.execSQL(sql) }
    internal fun verify(db: SQLiteDatabase) {
        val seen=mutableSetOf<String>()
        db.rawQuery("SELECT CASE WHEN typeof(type)='text' AND length(CAST(type AS BLOB)) BETWEEN 1 AND 16 THEN type ELSE '' END,CASE WHEN typeof(name)='text' AND length(CAST(name AS BLOB)) BETWEEN 1 AND 128 THEN name ELSE '' END,CASE WHEN typeof(tbl_name)='text' AND length(CAST(tbl_name AS BLOB)) BETWEEN 1 AND 128 THEN tbl_name ELSE '' END,CASE WHEN typeof(sql)='text' AND length(CAST(sql AS BLOB)) BETWEEN 1 AND 4096 THEN sql ELSE '' END FROM sqlite_master ORDER BY name LIMIT 5",null).use { cursor ->
            check(cursor.columnCount==4) { "Native session schema denied" }
            while(cursor.moveToNext()) {
                val values=(0..3).map { index ->
                    check(cursor.getType(index)==Cursor.FIELD_TYPE_STRING) { "Native session schema denied" }
                    val value=cursor.getString(index)
                    val maximum=if(index==3)4096 else if(index==0)16 else 128
                    check(value.length in 1..maximum && value.all { it.code in 0x20..0x7e }) { "Native session schema denied" }
                    value
                }
                val name=values[1]
                val expected=if(name=="android_metadata") "CREATE TABLE android_metadata (locale TEXT)" else tables[name]
                check(expected!=null && values[0]=="table" && values[2]==name && values[3]==expected && seen.add(name)) { "Native session schema denied" }
            }
        }
        check(seen.containsAll(tables.keys) && seen.size in 3..4) { "Native session schema denied" }
    }
}
