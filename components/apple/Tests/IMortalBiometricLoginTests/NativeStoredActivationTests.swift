import XCTest
import Foundation
import CryptoKit
@testable import IMortalBiometricLogin

final class NativeStoredActivationTests: XCTestCase {
    private func vector() throws -> (Data, Data, Data, [String: Any]) {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "native-session-activation.fixture", withExtension: "json"))
        let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: String])
        let issuer = try XCTUnwrap(Data(base64Encoded: fixture["issuer_spki_b64"]!))
        let payload = try XCTUnwrap(Data(base64Encoded: fixture["payload_b64"]!))
        let proof = try XCTUnwrap(Data(base64Encoded: fixture["signature_b64"]!))
        return (issuer, payload, proof, try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any]))
    }
    private func verify(_ issuer: Data, _ payload: Data, _ proof: Data, _ value: [String: Any],
        request: String? = nil, origin: String = "https://wallet.example", now: Int64 = 1_700_000_000,
        context: Bool = true) throws {
        let subject = try XCTUnwrap(value["subject"] as? [String: String])
        try NativeStoredActivationEvidence.verify(payload: payload, signature: proof,
            digest: NativeSessionEnvelope.digest(Data(NativeStoredActivationEvidence.domain.utf8) + payload + proof),
            issuer: issuer, origin: origin, account: subject["account_ref"]!, device: subject["device_ref"]!,
            request: request ?? (value["request_digest"] as! String), envelope: value["envelope_digest"] as! String,
            now: now, currentProtectedContext: { context })
    }
    func testSharedSignatureAndHistoricalReceipt() throws {
        let (key, payload, proof, value) = try vector()
        try verify(key, payload, proof, value)
        try verify(key, payload, proof, value, now: 1_700_003_600)
    }
    func testTamperingAndBindingDenied() throws {
        let (key, payload, proof, value) = try vector()
        var changed = proof; changed[0] ^= 1
        XCTAssertThrowsError(try verify(key, payload, changed, value))
        XCTAssertThrowsError(try verify(key, payload, proof, value, request: String(repeating: "9", count: 64)))
        XCTAssertThrowsError(try verify(key, payload, proof, value, origin: "https://other.example"))
        XCTAssertThrowsError(try verify(key, payload, proof, value, now: 1_699_999_999))
        XCTAssertThrowsError(try verify(key, payload, proof, value, context: false))
    }
    func testValidSignatureOverOverscopedOrDuplicateReceiptDenied() throws {
        let (_, _, _, value) = try vector()
        let key = P256.Signing.PrivateKey() // Software test fixture only.
        var object = value
        object["signer_fingerprint"] = NativeSessionEnvelope.digest(key.publicKey.derRepresentation)
        let canonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        let text = try XCTUnwrap(String(data: canonical, encoding: .ascii))
        for altered in [text.replacingOccurrences(of: "account-session-only", with: "wallet-owner"),
                        text.replacingOccurrences(of: "\"session_revision\":1", with: "\"session_revision\":1,\"session_revision\":1")] {
            let bytes = Data(altered.utf8)
            let signature = try key.signature(for: Data(NativeStoredActivationEvidence.domain.utf8) + bytes).rawRepresentation
            XCTAssertThrowsError(try verify(key.publicKey.derRepresentation, bytes, signature, object))
        }
    }
}
