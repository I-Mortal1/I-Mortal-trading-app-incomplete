import Foundation
import CSQLite

// Internal storage parsing only. Never accept SQLite coercions or C-string
// truncation as a canonical identity. Call only while positioned on SQLITE_ROW.
enum NativeSqliteRecordValue {
    static func text(_ query: OpaquePointer?, _ column: Int32, bytes: ClosedRange<Int>) throws -> String {
        guard sqlite3_column_type(query, column) == SQLITE_TEXT,
              let pointer = sqlite3_column_text(query, column) else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        let count = Int(sqlite3_column_bytes(query, column))
        guard bytes.contains(count) else { throw DurableNativeSessionStore.Failure.unavailable }
        let buffer = UnsafeBufferPointer(start: pointer, count: count)
        // All persisted identity fields are printable ASCII; no embedded NUL,
        // replacement decoding, invisible controls or noncanonical UTF-8.
        guard buffer.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }),
              let result = String(bytes: buffer, encoding: .utf8) else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        return result
    }

    static func blob(_ query: OpaquePointer?, _ column: Int32, bytes: ClosedRange<Int>) throws -> Data {
        guard sqlite3_column_type(query, column) == SQLITE_BLOB else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        let count = Int(sqlite3_column_bytes(query, column))
        guard bytes.contains(count), let pointer = sqlite3_column_blob(query, column) else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        return Data(bytes: pointer, count: count)
    }

    static func integer(_ query: OpaquePointer?, _ column: Int32) throws -> Int64 {
        guard sqlite3_column_type(query, column) == SQLITE_INTEGER else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        let result = sqlite3_column_int64(query, column)
        guard result > 0, result < Int64.max else { throw DurableNativeSessionStore.Failure.unavailable }
        return result
    }
}
