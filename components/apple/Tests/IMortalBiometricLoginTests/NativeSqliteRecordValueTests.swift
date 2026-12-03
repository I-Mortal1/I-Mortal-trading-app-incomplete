import XCTest
import CSQLite
@testable import IMortalBiometricLogin

final class NativeSqliteRecordValueTests: XCTestCase {
    private func row(_ sql: String, _ body: (OpaquePointer) throws -> Void) throws {
        var handle: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &handle), SQLITE_OK)
        let db = try XCTUnwrap(handle); defer { sqlite3_close(db) }
        var statement: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, sql, -1, &statement, nil), SQLITE_OK)
        let query = try XCTUnwrap(statement); defer { sqlite3_finalize(query) }
        XCTAssertEqual(sqlite3_step(query), SQLITE_ROW)
        try body(query)
    }

    func testTextUsesEntireValueAndRejectsCoercion() throws {
        try row("SELECT 'active'") { query in
            XCTAssertEqual(try NativeSqliteRecordValue.text(query, 0, bytes: 1...20), "active")
        }
        for value in ["CAST(X'616374697665006576696c' AS TEXT)", // active + NUL + evil
                      "CAST(X'ff' AS TEXT)", "CAST(X'c2a0' AS TEXT)", "char(10)",
                      "X'616374697665'", "123", "NULL", "''", "printf('%021d',1)"] {
            try row("SELECT " + value) { query in
                XCTAssertThrowsError(try NativeSqliteRecordValue.text(query, 0, bytes: 1...20))
            }
        }
    }

    func testExactIdentityLengthCannotHideSuffix() throws {
        let identity = String(repeating: "a", count: 64)
        try row("SELECT '" + identity + "'") { query in
            XCTAssertEqual(try NativeSqliteRecordValue.text(query, 0, bytes: 64...64), identity)
        }
        for value in ["'" + identity + "'||char(0)||'suffix'", "'" + identity + "a'", "'a'"] {
            try row("SELECT " + value) { query in
                XCTAssertThrowsError(try NativeSqliteRecordValue.text(query, 0, bytes: 64...64))
            }
        }
    }

    func testBlobTypeAndByteBoundsBeforeCopy() throws {
        try row("SELECT zeroblob(64)") { query in
            XCTAssertEqual(try NativeSqliteRecordValue.blob(query, 0, bytes: 64...64).count, 64)
        }
        for value in ["NULL", "'text'", "123", "zeroblob(0)", "zeroblob(63)", "zeroblob(65)", "zeroblob(65536)"] {
            try row("SELECT " + value) { query in
                XCTAssertThrowsError(try NativeSqliteRecordValue.blob(query, 0, bytes: 64...64))
            }
        }
    }

    func testGenerationRequiresCanonicalInteger() throws {
        for value in [Int64(1), Int64.max - 1] {
            try row("SELECT " + String(value)) { query in
                XCTAssertEqual(try NativeSqliteRecordValue.integer(query, 0), value)
            }
        }
        for value in ["'1'", "1.0", "X'31'", "NULL", "0", "-1", "9223372036854775807"] {
            try row("SELECT " + value) { query in
                XCTAssertThrowsError(try NativeSqliteRecordValue.integer(query, 0))
            }
        }
    }
}
