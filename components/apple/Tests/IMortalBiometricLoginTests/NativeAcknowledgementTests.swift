import XCTest
import Foundation
@testable import IMortalBiometricLogin

/// Synthetic decryption only; no software key replaces a production Enclave key.
final class NativeAcknowledgementTests: XCTestCase {
    private let enrollment = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
    private let profile = String(repeating: "c", count: 64)
    private let request = String(repeating: "a", count: 64)
    private let envelope = String(repeating: "b", count: 64)
    private func withStore(context: @escaping () -> Bool = { true },
        _ body: (DurableNativeSessionStore, URL) throws -> Void) throws {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: parent) }
        let directory = parent.resolvingSymlinksInPath().appendingPathComponent("session")
        let store = try DurableNativeSessionStore.createForAuthorizedEnrollment(directory: directory,
            profileDigest: profile, enrollmentID: enrollment, currentProtectedContext: context)
        try store.stageEncryptedPending(Data([1, 2, 3]), request: request, envelope: envelope)
        try body(store, directory)
    }
    private func record() throws -> Data {
        try NativePendingRecordEnvelope.pack(request: request, envelope: envelope, token: Data(repeating: 7, count: 32))
    }
    func testReserveCommitOneUseAndRestart() throws {
        try withStore { store, directory in
            var calls = 0
            let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, authorize, _ in
                calls += 1; try authorize(); return try self.record()
            })
            let reopened = try DurableNativeSessionStore.openExisting(directory: directory,
                profileDigest: profile, enrollmentID: enrollment, currentProtectedContext: { true })
            XCTAssertThrowsError(try reopened.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in
                XCTFail("Reserved attempt must not decrypt twice"); return Data()
            }))
            let receipt = try operation.complete()
            XCTAssertEqual(calls, 1)
            XCTAssertEqual(receipt.requestDigest, request)
            XCTAssertEqual(receipt.envelopeDigest, envelope)
            XCTAssertEqual(receipt.acknowledgement, try NativePendingRecordEnvelope.acknowledge(record: record(), request: request, envelope: envelope))
            XCTAssertFalse(String(describing: receipt).contains(receipt.acknowledgement))
            XCTAssertThrowsError(try operation.complete())
            XCTAssertThrowsError(try reopened.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in Data() }))
        }
    }
    func testWrongEnrollmentCannotReserveOrDecrypt() throws {
        try withStore { store, directory in
            XCTAssertThrowsError(try store.prepareAcknowledgement(enrollmentID: UUID(), decrypt: { _, _, _ in
                XCTFail("Wrong key must not decrypt"); return Data()
            }))
            XCTAssertThrowsError(try DurableNativeSessionStore.openExisting(directory: directory,
                profileDigest: profile, enrollmentID: UUID(), currentProtectedContext: { true }))
            let valid = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, authorize, _ in
                try authorize(); return try self.record()
            })
            _ = try valid.complete()
        }
    }
    func testCloseBurnsReservedAttempt() throws {
        try withStore { store, _ in
            let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in
                XCTFail("Closed attempt must not decrypt"); return Data()
            })
            operation.close(); operation.close()
            XCTAssertThrowsError(try operation.complete())
            XCTAssertThrowsError(try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in Data() }))
        }
    }
    func testLostContextDeniesAcknowledgementAndRetry() throws {
        var current = true
        try withStore(context: { current }) { store, _ in
            let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, authorize, _ in
                try authorize(); current = false; return try self.record()
            })
            XCTAssertThrowsError(try operation.complete())
            current = true
            XCTAssertThrowsError(try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in Data() }))
        }
    }
    func testReplacementDuringDecryptionIsPreserved() throws {
        try withStore { store, _ in
            let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, authorize, _ in
                try authorize()
                XCTAssertTrue(try store.prepareLocalLogout().complete())
                try store.stageEncryptedPending(Data([4, 5]), request: self.request, envelope: self.envelope)
                return try self.record()
            })
            XCTAssertThrowsError(try operation.complete())
            let replacement = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, authorize, _ in
                try authorize(); return try self.record()
            })
            _ = try replacement.complete()
        }
    }
    func testExpiryAndClockRollbackDenyBeforeDecrypt() throws {
        for elapsed in [60.0, -1.0] {
            try withStore { store, _ in
                var now = 100.0
                let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in
                    XCTFail("Expired attempt must not decrypt"); return Data()
                }, ticks: { now })
                now += elapsed
                XCTAssertThrowsError(try operation.complete())
            }
        }
    }
    func testWallClockExpiryAndRollbackDenyBeforeDecrypt() throws {
        for elapsed in [60.0, -1.0] {
            try withStore { store, _ in
                var now = 1_700_000_000.0
                let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in
                    XCTFail("Invalid wall clock must not decrypt"); return Data()
                }, ticks: { 100 }, seconds: { now })
                now += elapsed
                XCTAssertThrowsError(try operation.complete())
            }
        }
    }
    func testDecryptedBindingMismatchBurnsAttempt() throws {
        try withStore { store, _ in
            let operation = try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in
                try NativePendingRecordEnvelope.pack(request: String(repeating: "9", count: 64),
                    envelope: self.envelope, token: Data(repeating: 7, count: 32))
            })
            XCTAssertThrowsError(try operation.complete())
            XCTAssertThrowsError(try store.prepareAcknowledgement(enrollmentID: enrollment, decrypt: { _, _, _ in Data() }))
        }
    }
}
