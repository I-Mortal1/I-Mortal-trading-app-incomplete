import XCTest
import CSQLite
@testable import IMortalBiometricLogin

final class NativeSqliteConnectionPolicyTests: XCTestCase {
    func testExtensionLoaderDisabledOrCompiledOut() throws {
        var handle: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &handle), SQLITE_OK)
        let db = try XCTUnwrap(handle); defer { sqlite3_close(db) }
        // Enable only the C API when present, then prove our helper disables it.
        // No extension or external file is loaded by this test.
        var enabled: Int32 = -1
        _ = imortal_sqlite_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 1, &enabled)
        XCTAssertEqual(imortal_sqlite_disable_extension_loading(db), SQLITE_OK)
        var actual: Int32 = -1
        let result = imortal_sqlite_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, -1, &actual)
        if result == SQLITE_OK {
            XCTAssertEqual(actual, 0)
        } else {
            XCTAssertEqual(sqlite3_compileoption_used("OMIT_LOAD_EXTENSION"), 1)
            XCTAssertTrue(result == SQLITE_ERROR || result == SQLITE_MISUSE)
            XCTAssertEqual(actual, -1)
        }
        XCTAssertNotEqual(sqlite3_exec(db, "SELECT load_extension('synthetic-unavailable')", nil, nil, nil), SQLITE_OK)
    }
    func testMissingConnectionIsNotACompiledOutLoader() {
        XCTAssertEqual(imortal_sqlite_disable_extension_loading(nil), SQLITE_MISUSE)
    }
    func testRestrictionsAndValidRecords() throws {
        var handle: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &handle), SQLITE_OK)
        let db = try XCTUnwrap(handle); defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, "CREATE TABLE blobs(value BLOB)", nil, nil, nil), SQLITE_OK)
        try NativeSqliteConnectionPolicy.apply(db)
        for sql in ["ATTACH DATABASE ':memory:' AS extra", "SELECT load_extension('synthetic-unavailable')",
                    "SELECT zeroblob(65537)", "SELECT ?17", "SELECT \"not_a_string\""] {
            XCTAssertNotEqual(sqlite3_exec(db, sql, nil, nil, nil), SQLITE_OK)
        }
        XCTAssertEqual(sqlite3_exec(db, "INSERT INTO blobs VALUES(zeroblob(32768))", nil, nil, nil), SQLITE_OK)
    }
}
