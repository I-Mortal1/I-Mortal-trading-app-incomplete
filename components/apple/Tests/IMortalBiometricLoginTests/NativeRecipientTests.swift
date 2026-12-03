import XCTest
import Foundation
import CryptoKit
import LocalAuthentication
import Security
@testable import IMortalBiometricLogin

final class NativeRecipientTests: XCTestCase {
    func testSigningMetadataRequiresSecureEnclaveAndP256() {
        let approved: [String: Any] = [
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave as String,
            kSecAttrKeySizeInBits as String: 256
        ]
        XCTAssertTrue(HardwareSigningKeyPolicy.matches(approved))
        XCTAssertFalse(HardwareSigningKeyPolicy.matches(nil))
        for field in approved.keys {
            var missing = approved
            missing.removeValue(forKey: field)
            XCTAssertFalse(HardwareSigningKeyPolicy.matches(missing))
        }
        var software = approved
        software[kSecAttrTokenID as String] = "synthetic-software-token"
        XCTAssertFalse(HardwareSigningKeyPolicy.matches(software))
        var wrongSize = approved
        wrongSize[kSecAttrKeySizeInBits as String] = 384
        XCTAssertFalse(HardwareSigningKeyPolicy.matches(wrongSize))
    }
    func testZeroApprovalCannotEnrollProveOrApprove() {
        let key = TransactionApprovalKey(approvalID: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!)
        func expectInvalid(_ operation: () throws -> Void) {
            XCTAssertThrowsError(try operation()) { error in
                switch error {
                case TransactionApprovalKey.Failure.invalidEnrollment: break
                default: XCTFail("Invalid approval reached a different failure boundary")
                }
            }
        }
        expectInvalid { _ = try key.createForAuthorizedEnrollment() }
        expectInvalid { _ = try key.provePossession(canonicalChallenge: Data([1])) }
        expectInvalid { _ = try key.approveTransaction(canonicalChallenge: Data([1]), displaySummary: "Synthetic boundary check") }
    }
    func testZeroRegistrationCannotEnrollOrProve() {
        let key = RegistrationDeviceKey(registrationID: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!)
        func expectInvalid(_ operation: () throws -> Void) {
            XCTAssertThrowsError(try operation()) { error in
                switch error {
                case RegistrationDeviceKey.Failure.invalidRegistration: break
                default: XCTFail("Invalid registration reached a different failure boundary")
                }
            }
        }
        expectInvalid { _ = try key.createForAuthorizedRegistration() }
        func expectForbidden(_ operation: () throws -> Void) {
            XCTAssertThrowsError(try operation()) { error in
                switch error {
                case RegistrationDeviceKey.Failure.originalRegistrationSigningForbidden: break
                default: XCTFail("Original registration signing was not permanently rejected")
                }
            }
        }
        expectForbidden { _ = try key.provePossession(canonicalChallenge: Data([1])) }
        let context = LAContext()
        defer { context.invalidate() }
        var authorized = false
        expectForbidden { _ = try key.proveRecipientPossession(canonicalChallenge: Data([1]),
            expectedFingerprint: String(repeating: "f", count: 64), context: context,
            authorize: { authorized = true }) }
        XCTAssertFalse(authorized)
    }
    func testInvalidRegistrationChallengesFailBeforeKeyLookup() {
        let key = RegistrationDeviceKey(registrationID: UUID())
        for challenge in [Data(), Data(repeating: 0, count: 16385)] {
            XCTAssertThrowsError(try key.provePossession(canonicalChallenge: challenge)) { error in
                switch error {
                case RegistrationDeviceKey.Failure.originalRegistrationSigningForbidden: break
                default: XCTFail("Invalid challenge reached a different failure boundary")
                }
            }
            let context = LAContext()
            defer { context.invalidate() }
            var authorized = false
            XCTAssertThrowsError(try key.proveRecipientPossession(canonicalChallenge: challenge,
                expectedFingerprint: String(repeating: "f", count: 64), context: context,
                authorize: { authorized = true })) { error in
                switch error {
                case RegistrationDeviceKey.Failure.originalRegistrationSigningForbidden: break
                default: XCTFail("Invalid recipient challenge reached a different failure boundary")
                }
            }
            XCTAssertFalse(authorized)
        }
    }
    private let subject = ["account_ref": String(repeating: "1", count: 64),
        "device_ref": String(repeating: "2", count: 64),
        "session_ref": String(repeating: "3", count: 64),
        "grant_ref": String(repeating: "4", count: 64)]
    private func make(seconds: @escaping () -> Int64 = { 1700000000 },
                      ticks: @escaping () -> TimeInterval = { 100 },
                      channel: @escaping () -> Bool = { true }) throws -> NativeSessionRecipient {
        try NativeSessionRecipient(subject: subject, commit: String(repeating: "e", count: 64),
            fingerprint: String(repeating: "f", count: 64), expiresAt: 1700000060,
            channel: channel, seconds: seconds, ticks: ticks)
    }
    func testCanonicalPublicRequestAndIndependentEphemeralKeys() throws {
        let first = try make(); defer { first.close() }
        let second = try make(); defer { second.close() }
        let request = try first.requestBytes()
        let value = try XCTUnwrap(JSONSerialization.jsonObject(with: request) as? [String: Any])
        XCTAssertEqual(value["protocol"] as? String, "imortal-native-session-recipient-v1")
        XCTAssertEqual(value["subject"] as? [String: String], subject)
        let encoded = try XCTUnwrap(value["recipient_spki"] as? String)
        let spki = try XCTUnwrap(Data(base64Encoded: encoded))
        XCTAssertNoThrow(try P256.KeyAgreement.PublicKey(derRepresentation: spki))
        XCTAssertNotEqual(request, try second.requestBytes())
        XCTAssertEqual(request, try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes]))
    }
    func testCloseIsTerminal() throws {
        let recipient = try make(); recipient.close(); recipient.close()
        XCTAssertThrowsError(try recipient.requestBytes())
        XCTAssertThrowsError(try recipient.signRecipient(using: RegistrationDeviceKey(registrationID: UUID())))
    }
    func testChannelRevocationCannotResume() throws {
        var allowed = true
        let recipient = try make(channel: { allowed }); defer { recipient.close() }
        allowed = false; XCTAssertThrowsError(try recipient.requestBytes())
        allowed = true; XCTAssertThrowsError(try recipient.requestBytes())
    }
    func testWallClockRollbackAndExpiryCannotResume() throws {
        for changed in [Int64(1699999999), Int64(1700000060)] {
            var now: Int64 = 1700000000
            let recipient = try make(seconds: { now }); defer { recipient.close() }
            now = changed; XCTAssertThrowsError(try recipient.requestBytes())
            now = 1700000000; XCTAssertThrowsError(try recipient.requestBytes())
        }
    }
    func testMonotonicRollbackAndTimeout() throws {
        for changed in [TimeInterval(99), TimeInterval(160)] {
            var tick: TimeInterval = 100
            let recipient = try make(ticks: { tick }); defer { recipient.close() }
            tick = changed; XCTAssertThrowsError(try recipient.requestBytes())
            tick = 100; XCTAssertThrowsError(try recipient.requestBytes())
        }
    }
    func testMalformedContextDeniedBeforeHardwareAccess() {
        for expiry in [Int64(1700000000), Int64(1700000061)] {
            XCTAssertThrowsError(try NativeSessionRecipient(subject: subject,
                commit: String(repeating: "e", count: 64), fingerprint: String(repeating: "f", count: 64),
                expiresAt: expiry, channel: { true }, seconds: { 1700000000 }, ticks: { 100 }))
        }
        XCTAssertThrowsError(try NativeSessionRecipient(subject: [:], commit: "bad", fingerprint: "bad",
            expiresAt: 1700000060, channel: { true }, seconds: { 1700000000 }, ticks: { 100 }))
    }
}
