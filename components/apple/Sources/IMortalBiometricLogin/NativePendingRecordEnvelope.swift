import Foundation
import CryptoKit

/// Module-only storage binding; caller owns and clears the decrypted record.
enum NativePendingRecordEnvelope {
    enum Failure: Error { case denied }
    private static func prefix(request: String, envelope: String) throws -> Data {
        let valid: (String) -> Bool = { value in
            value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        guard valid(request), valid(envelope) else { throw Failure.denied }
        return Data("I-MORTAL:NATIVE-PENDING:V1\n\(request)\n\(envelope)\n".utf8)
    }
    static func pack(request: String, envelope: String, token: Data) throws -> Data {
        guard token.count == 32 else { throw Failure.denied }
        return try prefix(request: request, envelope: envelope) + token
    }
    /// Future durable store must call ONLY after reopening/validating persisted
    /// ciphertext; this primitive itself proves no persistence or activation.
    static func acknowledge(record: Data, request: String, envelope: String) throws -> String {
        let expected = try prefix(request: request, envelope: envelope)
        guard record.count == expected.count + 32, record.prefix(expected.count) == expected else { throw Failure.denied }
        var token = Data(record.suffix(32))
        defer { token.resetBytes(in: token.startIndex..<token.endIndex) }
        let mac = HMAC<SHA256>.authenticationCode(for: Data("I-MORTAL:NATIVE-SESSION-STORED:V1\n\(envelope)".utf8), using: SymmetricKey(data: token))
        return Data(mac).base64EncodedString()
    }
}
