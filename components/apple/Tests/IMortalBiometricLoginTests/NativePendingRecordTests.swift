import XCTest
import Foundation
import CryptoKit
@testable import IMortalBiometricLogin

final class NativePendingRecordTests: XCTestCase {
    func testAcknowledgementMatchesProtocol() throws {
        let request = String(repeating: "a", count: 64), envelope = String(repeating: "b", count: 64)
        var token = Data((0..<32).map { UInt8($0) })
        defer { token.resetBytes(in: token.startIndex..<token.endIndex) }
        var record = try NativePendingRecordEnvelope.pack(request: request, envelope: envelope, token: token)
        defer { record.resetBytes(in: record.startIndex..<record.endIndex) }
        let expected = HMAC<SHA256>.authenticationCode(for: Data("I-MORTAL:NATIVE-SESSION-STORED:V1\n\(envelope)".utf8), using: SymmetricKey(data: token))
        XCTAssertEqual(try NativePendingRecordEnvelope.acknowledge(record: record, request: request, envelope: envelope), Data(expected).base64EncodedString())
        XCTAssertThrowsError(try NativePendingRecordEnvelope.acknowledge(record: record, request: envelope, envelope: envelope))
        XCTAssertThrowsError(try NativePendingRecordEnvelope.acknowledge(record: record, request: request, envelope: request))
        XCTAssertThrowsError(try NativePendingRecordEnvelope.acknowledge(record: record + Data([0]), request: request, envelope: envelope))
    }
    func testInvalidBindingsAndLengthsDenied() {
        XCTAssertThrowsError(try NativePendingRecordEnvelope.pack(request: "bad", envelope: "bad", token: Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try NativePendingRecordEnvelope.pack(request: String(repeating: "a", count: 64), envelope: String(repeating: "b", count: 64), token: Data()))
    }
}
