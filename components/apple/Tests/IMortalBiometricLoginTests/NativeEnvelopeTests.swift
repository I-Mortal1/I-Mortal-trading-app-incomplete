import XCTest
import Foundation
import CryptoKit
@testable import IMortalBiometricLogin

final class NativeEnvelopeTests: XCTestCase {
    private func vector() throws -> (Data, Data, Data, P256.KeyAgreement.PrivateKey) {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "native-session-envelope.fixture", withExtension: "json"))
        let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: String])
        let request = try XCTUnwrap(Data(base64Encoded: fixture["request_b64"]!))
        let envelope = try XCTUnwrap(Data(base64Encoded: fixture["envelope_b64"]!))
        // PUBLIC SYNTHETIC scalar 7, matching the shared Python/.NET fixture.
        // No real enrollment or device key is imported by this test.
        var raw = Data(repeating: 0, count: 32); raw[31] = 7
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
        let token = Data((0..<32).map { UInt8($0) })
        return (request, envelope, token, key)
    }
    func testSharedPythonEnvelopeVector() throws {
        let (request, envelope, token, key) = try vector()
        XCTAssertEqual(try NativeSessionEnvelope.decrypt(envelope, request: request, key: key), token)
    }
    func testWrongRecipientAndRequestDenied() throws {
        let (request, envelope, _, key) = try vector()
        XCTAssertThrowsError(try NativeSessionEnvelope.decrypt(envelope, request: request + Data([0]), key: key))
        XCTAssertThrowsError(try NativeSessionEnvelope.decrypt(envelope, request: request, key: P256.KeyAgreement.PrivateKey()))
    }
    func testNoncanonicalAndDuplicateFieldsDenied() throws {
        let (request, envelope, _, key) = try vector()
        XCTAssertThrowsError(try NativeSessionEnvelope.decrypt(envelope + Data([10]), request: request, key: key))
        let text = try XCTUnwrap(String(data: envelope, encoding: .ascii))
        let duplicate = text.replacingOccurrences(of: "\"nonce\":", with: "\"nonce\":\"AAAAAAAAAAAAAAAA\",\"nonce\":")
        XCTAssertThrowsError(try NativeSessionEnvelope.decrypt(Data(duplicate.utf8), request: request, key: key))
    }
    func testCiphertextTamperingAndBoundsDenied() throws {
        let (request, envelope, _, key) = try vector()
        var changed = envelope
        changed[15] = changed[15] == 65 ? 66 : 65
        for wire in [Data(), Data(repeating: 0, count: 2049), changed] {
            XCTAssertThrowsError(try NativeSessionEnvelope.decrypt(wire, request: request, key: key))
        }
    }
}
