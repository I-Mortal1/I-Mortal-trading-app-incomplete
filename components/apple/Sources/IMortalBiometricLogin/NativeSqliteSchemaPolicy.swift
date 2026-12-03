import CSQLite
import Foundation

// I_Mortal exact iOS/macOS schema. No implicit schema creation on open.
enum NativeSqliteSchemaPolicy {
    private static let tables: [String:String] = [
        "metadata": "CREATE TABLE metadata(id INTEGER PRIMARY KEY CHECK(id=1),profile TEXT NOT NULL,generation INTEGER NOT NULL,enrollment TEXT NOT NULL)",
        "credential": "CREATE TABLE credential(id INTEGER PRIMARY KEY CHECK(id=1),request TEXT NOT NULL,envelope TEXT NOT NULL,ciphertext BLOB NOT NULL,digest TEXT NOT NULL,stage TEXT NOT NULL,activation BLOB,activation_signature BLOB,activation_digest TEXT)",
        "replacement": "CREATE TABLE replacement(id INTEGER PRIMARY KEY CHECK(id=1),base_generation INTEGER NOT NULL,stage TEXT NOT NULL CHECK(stage IN ('pending','ack-preparing','ack-prepared')),base_request TEXT NOT NULL,base_envelope TEXT NOT NULL,base_digest TEXT NOT NULL,request TEXT NOT NULL,envelope TEXT NOT NULL,ciphertext BLOB NOT NULL,digest TEXT NOT NULL)"
    ]
    static func create(_ db: OpaquePointer) throws {
        for name in tables.keys.sorted() {
            guard let sql=tables[name], sqlite3_exec(db,sql,nil,nil,nil)==SQLITE_OK else { throw DurableNativeSessionStore.Failure.unavailable }
        }
    }
    static func verify(_ db: OpaquePointer) throws {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db,"SELECT CASE WHEN typeof(type)='text' AND length(CAST(type AS BLOB)) BETWEEN 1 AND 16 THEN type ELSE '' END,CASE WHEN typeof(name)='text' AND length(CAST(name AS BLOB)) BETWEEN 1 AND 128 THEN name ELSE '' END,CASE WHEN typeof(tbl_name)='text' AND length(CAST(tbl_name AS BLOB)) BETWEEN 1 AND 128 THEN tbl_name ELSE '' END,CASE WHEN typeof(sql)='text' AND length(CAST(sql AS BLOB)) BETWEEN 1 AND 4096 THEN sql ELSE '' END FROM sqlite_master ORDER BY name LIMIT 5",-1,&statement,nil)==SQLITE_OK, let query=statement else { throw DurableNativeSessionStore.Failure.unavailable }
        defer { sqlite3_finalize(query) }
        guard sqlite3_column_count(query)==4 else { throw DurableNativeSessionStore.Failure.unavailable }
        var seen=Set<String>()
        while true {
            let status=sqlite3_step(query)
            if status==SQLITE_DONE { break }
            guard status==SQLITE_ROW else { throw DurableNativeSessionStore.Failure.unavailable }
            var values=[String]()
            for index in 0..<4 {
                guard sqlite3_column_type(query,Int32(index))==SQLITE_TEXT, let text=sqlite3_column_text(query,Int32(index)) else { throw DurableNativeSessionStore.Failure.unavailable }
                let count=Int(sqlite3_column_bytes(query,Int32(index)))
                let maximum=index == 3 ? 4096 : index == 0 ? 16 : 128
                guard count > 0, count <= maximum else { throw DurableNativeSessionStore.Failure.unavailable }
                let bytes=UnsafeBufferPointer(start:text,count:count)
                guard bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7e }),
                      let value=String(bytes:bytes,encoding:.utf8) else { throw DurableNativeSessionStore.Failure.unavailable }
                values.append(value)
            }
            let name=values[1]
            guard values[0]=="table",values[2]==name, let expected=tables[name],values[3]==expected,seen.insert(name).inserted else { throw DurableNativeSessionStore.Failure.unavailable }
        }
        guard seen==Set(tables.keys) else { throw DurableNativeSessionStore.Failure.unavailable }
    }
}
