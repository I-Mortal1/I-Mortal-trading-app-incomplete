import CSQLite

// Shared iOS/macOS policy. Extension loading must be disabled or compiled out;
// other unsupported native options fail closed.
enum NativeSqliteConnectionPolicy {
    static func apply(_ db: OpaquePointer) throws {
        let settings: [(Int32, Int32)] = [
            (SQLITE_DBCONFIG_DEFENSIVE, 1), (SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0),
            (SQLITE_DBCONFIG_WRITABLE_SCHEMA, 0),
            (SQLITE_DBCONFIG_DQS_DDL, 0), (SQLITE_DBCONFIG_DQS_DML, 0),
            (SQLITE_DBCONFIG_ENABLE_TRIGGER, 0), (SQLITE_DBCONFIG_ENABLE_VIEW, 0),
            (SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, 0)
        ]
        for (option, value) in settings {
            var actual: Int32 = -1
            guard imortal_sqlite_db_config(db, option, value, &actual) == SQLITE_OK, actual == value else {
                throw DurableNativeSessionStore.Failure.unavailable
            }
        }
        guard imortal_sqlite_disable_extension_loading(db) == SQLITE_OK else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        let limits: [(Int32, Int32)] = [
            (SQLITE_LIMIT_LENGTH, 65536), (SQLITE_LIMIT_SQL_LENGTH, 8192),
            (SQLITE_LIMIT_COLUMN, 32), (SQLITE_LIMIT_EXPR_DEPTH, 32),
            (SQLITE_LIMIT_COMPOUND_SELECT, 8), (SQLITE_LIMIT_ATTACHED, 0),
            (SQLITE_LIMIT_VARIABLE_NUMBER, 16), (SQLITE_LIMIT_TRIGGER_DEPTH, 0),
            (SQLITE_LIMIT_WORKER_THREADS, 0)
        ]
        for (option, value) in limits {
            _ = sqlite3_limit(db, option, value)
            guard sqlite3_limit(db, option, -1) == value else { throw DurableNativeSessionStore.Failure.unavailable }
        }
        // Fixed internal SQL; configuration success alone does not prove support.
        guard sqlite3_busy_timeout(db, 1000) == SQLITE_OK else { throw DurableNativeSessionStore.Failure.unavailable }
        try requireInteger(db, "PRAGMA busy_timeout", 1000)
        try requireInteger(db, "SELECT sqlite_compileoption_used('TEMP_STORE=0')", 0)
        let pragmas: [(String, Int32)] = [
            ("temp_store", 2), ("synchronous", 3), ("secure_delete", 1), ("cell_size_check", 1)
        ]
        for (name, value) in pragmas {
            guard sqlite3_exec(db, "PRAGMA \(name)=\(value)", nil, nil, nil) == SQLITE_OK else {
                throw DurableNativeSessionStore.Failure.unavailable
            }
            try requireInteger(db, "PRAGMA \(name)", value)
        }
    }
    static func verifyStoreVersion(_ db: OpaquePointer) throws {
        try requireInteger(db, "PRAGMA user_version", 3)
    }
    static func verifyDeleteJournal(_ db: OpaquePointer) throws {
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        guard sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &statement, nil) == SQLITE_OK,
              let query=statement, sqlite3_column_count(query)==1,
              sqlite3_step(query)==SQLITE_ROW, sqlite3_column_type(query,0)==SQLITE_TEXT,
              let text=sqlite3_column_text(query,0), sqlite3_column_bytes(query,0)==6,
              UnsafeBufferPointer(start:text,count:6).elementsEqual("delete".utf8),
              sqlite3_step(query)==SQLITE_DONE else { throw DurableNativeSessionStore.Failure.unavailable }
    }
    private static func requireInteger(_ db: OpaquePointer, _ sql: String, _ expected: Int32) throws {
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK,
              let query = statement, sqlite3_column_count(query) == 1,
              sqlite3_step(query) == SQLITE_ROW, sqlite3_column_type(query, 0) == SQLITE_INTEGER,
              sqlite3_column_int64(query, 0) == Int64(expected), sqlite3_step(query) == SQLITE_DONE else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
    }
}
