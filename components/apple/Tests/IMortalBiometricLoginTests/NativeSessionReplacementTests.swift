import XCTest
import Foundation
import CryptoKit
@testable import IMortalBiometricLogin

final class NativeSessionReplacementTests: XCTestCase {
    private func fixture() throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "native-session-activation.fixture", withExtension: "json"))
        let vector = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: String])
        let payload = try XCTUnwrap(Data(base64Encoded: vector["payload_b64"]!))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
    }
    func testSignedReplacementLineageAndFreshness() throws {
        let signer = P256.Signing.PrivateKey() // Software fixture only.
        var allowed = true
        let profile = try NativeSessionStoreProfile(origin: "https://wallet.example",
            accountRef: String(repeating: "a", count: 64), deviceRef: String(repeating: "b", count: 64),
            enrollmentID: UUID(), pinnedIssuerSPKI: signer.publicKey.derRepresentation,
            currentProtectedContext: { allowed })
        var old = try fixture()
        old["signer_fingerprint"] = profile.issuerFingerprint
        var next = old
        for name in ["request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest", "native_nonce"] {
            next[name] = NativeSessionEnvelope.digest(Data("replacement:\(name)".utf8))
        }
        next["session_revision"] = 2; next["issued_at"] = 1_700_000_005; next["expires_at"] = 1_700_000_035
        func receipt(_ object: [String: Any]) throws -> NativeSessionReplacementEvidence.Receipt {
            let payload = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
            let message = Data(NativeStoredActivationEvidence.domain.utf8) + payload
            let signature = try signer.signature(for: message).rawRepresentation
            return .init(request: object["request_digest"] as! String, envelope: object["envelope_digest"] as! String,
                payload: payload, signature: signature, digest: NativeSessionEnvelope.digest(message + signature))
        }
        func verify(_ a: [String: Any], _ b: [String: Any], now: Int64 = 1_700_000_010) throws {
            try NativeSessionReplacementEvidence.verify(profile: profile, current: receipt(a), replacement: receipt(b), now: now)
        }
        try verify(old, next)
        XCTAssertThrowsError(try verify(old, old))
        for name in ["request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest", "native_nonce"] {
            var bad = next; bad[name] = old[name]; XCTAssertThrowsError(try verify(old, bad))
        }
        for name in ["account_ref", "device_ref", "session_ref", "grant_ref"] {
            var bad = next; var subject = try XCTUnwrap(bad["subject"] as? [String: String])
            subject[name] = String(repeating: "9", count: 64); bad["subject"] = subject
            XCTAssertThrowsError(try verify(old, bad))
        }
        for revision in [Int64(0), 1, 3, Int64.max] {
            var bad = next; bad["session_revision"] = revision
            XCTAssertThrowsError(try verify(old, bad))
        }
        var maximum = old; maximum["session_revision"] = Int64.max
        XCTAssertThrowsError(try verify(maximum, next))
        var earlier = next; earlier["issued_at"] = 1_699_999_999; earlier["expires_at"] = 1_700_000_029
        XCTAssertThrowsError(try verify(old, earlier))
        XCTAssertThrowsError(try verify(old, next, now: 1_700_000_004))
        XCTAssertThrowsError(try verify(old, next, now: 1_700_000_035))
        var historical = next; historical["issued_at"] = 1_700_000_031; historical["expires_at"] = 1_700_000_061
        try verify(old, historical, now: 1_700_000_040)
        allowed = false; XCTAssertThrowsError(try verify(old, next)); allowed = true
        let valid = try receipt(next)
        var badSignature = valid.signature; badSignature[0] ^= 1
        let tampered = NativeSessionReplacementEvidence.Receipt(request: valid.request, envelope: valid.envelope,
            payload: valid.payload, signature: badSignature, digest: valid.digest)
        XCTAssertThrowsError(try NativeSessionReplacementEvidence.verify(profile: profile,
            current: receipt(old), replacement: tampered, now: 1_700_000_010))
        XCTAssertEqual(valid.description, "NativeReplacementReceipt [redacted]")
    }
}
