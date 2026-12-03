import Foundation
import CryptoKit

/// Module-only cryptography. No account, durable storage or activation authority.
enum NativeSessionEnvelope {
    enum Failure: Error { case denied }
    static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    static func decrypt(_ wire: Data, request: Data, key: P256.KeyAgreement.PrivateKey) throws -> Data {
        do {
            guard !wire.isEmpty, wire.count <= 2048, wire.allSatisfy({ $0 <= 127 }),
                  let value = try JSONSerialization.jsonObject(with: wire) as? [String: String],
                  Set(value.keys) == Set(["ciphertext", "nonce", "protocol", "request_digest", "sender_spki"]),
                  value["protocol"] == "imortal-native-session-envelope-v1",
                  value["request_digest"] == digest(request),
                  try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes]) == wire
            else { throw Failure.denied }
            func decode(_ name: String, count: Int) throws -> Data {
                guard let text = value[name], let data = Data(base64Encoded: text), data.count == count,
                      data.base64EncodedString() == text else { throw Failure.denied }
                return data
            }
            let senderBytes = try decode("sender_spki", count: 91)
            let sender = try P256.KeyAgreement.PublicKey(derRepresentation: senderBytes)
            guard sender.derRepresentation == senderBytes else { throw Failure.denied }
            let nonce = try decode("nonce", count: 12)
            let ciphertext = try decode("ciphertext", count: 48)
            let header = try JSONSerialization.data(withJSONObject: ["protocol": value["protocol"]!,
                "request_digest": value["request_digest"]!, "sender_spki": value["sender_spki"]!],
                options: [.sortedKeys, .withoutEscapingSlashes])
            let shared = try key.sharedSecretFromKeyAgreement(with: sender)
            let derived = shared.hkdfDerivedSymmetricKey(using: SHA256.self,
                salt: Data(SHA256.hash(data: request)),
                sharedInfo: Data("I-MORTAL:NATIVE-SESSION-TOKEN:V1\0".utf8), outputByteCount: 32)
            let sealed = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: Data(ciphertext.prefix(32)), tag: Data(ciphertext.suffix(16)))
            let token = try AES.GCM.open(sealed, using: derived, authenticating: header)
            guard token.count == 32 else { throw Failure.denied }
            return token
        } catch { throw Failure.denied }
    }
}
