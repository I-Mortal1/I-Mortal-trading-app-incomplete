import XCTest
@testable import IMortalBiometricLogin

final class NativeLocalLogoutTests: XCTestCase {
    private let request = String(repeating: "a", count: 64)
    private let envelope = String(repeating: "b", count: 64)
    private func withStore(_ body: (DurableNativeSessionStore, URL) throws -> Void) throws {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: parent) }
        let directory = parent.resolvingSymlinksInPath().appendingPathComponent("private-session")
        let store = try DurableNativeSessionStore.createForAuthorizedEnrollment(directory: directory,
            profileDigest: String(repeating: "c", count: 64), enrollmentID: UUID(uuidString: "11111111-1111-4111-8111-111111111111")!, currentProtectedContext: { true })
        try body(store, directory)
    }
    func testEmptyCaptureCannotDeleteLaterSession() throws {
        try withStore { store, _ in
            let old = try store.prepareLocalLogout()
            try store.stageEncryptedPending(Data([1, 2, 3]), request: request, envelope: envelope)
            XCTAssertFalse(try old.complete())
            XCTAssertTrue(try store.prepareLocalLogout().complete())
        }
    }
    func testStaleCaptureCannotDeleteReplacementWithIdenticalCiphertext() throws {
        try withStore { store, _ in
            try store.stageEncryptedPending(Data([1, 2, 3]), request: request, envelope: envelope)
            let stale = try store.prepareLocalLogout()
            XCTAssertTrue(try store.prepareLocalLogout().complete())
            try store.stageEncryptedPending(Data([1, 2, 3]), request: request, envelope: envelope)
            XCTAssertFalse(try stale.complete())
            XCTAssertTrue(try store.prepareLocalLogout().complete())
        }
    }
    func testOneUseAndClose() throws {
        try withStore { store, _ in
            try store.stageEncryptedPending(Data([1]), request: request, envelope: envelope)
            let logout = try store.prepareLocalLogout()
            XCTAssertTrue(try logout.complete())
            XCTAssertThrowsError(try logout.complete())
            let closed = try store.prepareLocalLogout(); closed.close()
            XCTAssertThrowsError(try closed.complete())
        }
    }
    func testRestartAndProfileMismatch() throws {
        try withStore { store, directory in
            try store.stageEncryptedPending(Data([1]), request: request, envelope: envelope)
            XCTAssertThrowsError(try DurableNativeSessionStore.openExisting(directory: directory,
                profileDigest: String(repeating: "d", count: 64), enrollmentID: UUID(uuidString: "11111111-1111-4111-8111-111111111111")!, currentProtectedContext: { true }))
            let restarted = try DurableNativeSessionStore.openExisting(directory: directory,
                profileDigest: String(repeating: "c", count: 64), enrollmentID: UUID(uuidString: "11111111-1111-4111-8111-111111111111")!, currentProtectedContext: { true })
            XCTAssertTrue(try restarted.prepareLocalLogout().complete())
        }
    }
    func testLostContextDoesNotClearStoredSession() throws {
        try withStore { store, directory in
            try store.stageEncryptedPending(Data([1]), request: request, envelope: envelope)
            var current = true
            let observed = try DurableNativeSessionStore.openExisting(directory: directory,
                profileDigest: String(repeating: "c", count: 64), enrollmentID: UUID(uuidString: "11111111-1111-4111-8111-111111111111")!, currentProtectedContext: { current })
            let logout = try observed.prepareLocalLogout(); current = false
            XCTAssertThrowsError(try logout.complete())
            XCTAssertTrue(try store.prepareLocalLogout().complete())
        }
    }
    func testDanglingSQLiteSidecarsAreDeniedBeforeOpen() throws {
        for suffix in ["-journal", "-wal", "-shm"] {
            try withStore { store, directory in
                let sidecar = directory.appendingPathComponent("session.sqlite3" + suffix)
                let target = directory.appendingPathComponent("must-not-be-created")
                try FileManager.default.createSymbolicLink(at: sidecar, withDestinationURL: target)
                defer { try? FileManager.default.removeItem(at: sidecar) }
                XCTAssertThrowsError(try store.prepareLocalLogout())
                XCTAssertFalse(FileManager.default.fileExists(atPath: target.path))
            }
        }
    }
}
