import Foundation
import CryptoKit

/// Integrity verification only. Does not promote a pending record, unlock an
/// account, extend a session or replace fresh server/TEE validation. Live nonce
/// and deadline checks are separately required by NativeSessionActivation.
enum NativeStoredActivationEvidence {
    enum Failure: Error { case unavailable }
    static let domain = "I-MORTAL:NATIVE-SESSION-ACTIVATION:V1\n"
    private static func hex(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    static func verify(payload: Data, signature: Data, digest: String, issuer: Data,
        origin: String, account: String, device: String, request: String, envelope: String,
        now: Int64, currentProtectedContext: () -> Bool) throws {
        do {
            guard currentProtectedContext(), now >= 0, (1...4096).contains(payload.count), signature.count == 64, issuer.count == 91,
                  payload.allSatisfy({ $0 < 128 }), [account, device, request, envelope, digest].allSatisfy(hex),
                  let url = URLComponents(string: origin), url.scheme == "https", let host = url.host, !host.isEmpty,
                  url.user == nil, url.password == nil, url.path.isEmpty, url.query == nil, url.fragment == nil,
                  origin.utf8.allSatisfy({ $0 > 32 && $0 < 127 && $0 != 34 && $0 != 92 }) else { throw Failure.unavailable }
            let key = try P256.Signing.PublicKey(derRepresentation: issuer)
            let message = Data(domain.utf8) + payload
            guard key.derRepresentation == issuer,
                  key.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature), for: message),
                  NativeSessionEnvelope.digest(message + signature) == digest,
                  let value = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                  let subject = value["subject"] as? [String: String],
                  Set(subject.keys) == ["account_ref", "device_ref", "session_ref", "grant_ref"],
                  subject.values.allSatisfy(hex), subject["account_ref"] == account, subject["device_ref"] == device,
                  let text = String(data: payload, encoding: .ascii) else { throw Failure.unavailable }
            func field(_ name: String) throws -> String {
                guard let v = value[name] as? String, hex(v) else { throw Failure.unavailable }; return v
            }
            func integer(_ name: String) throws -> Int64 {
                let expression = try NSRegularExpression(pattern: "\"\(name)\":([0-9]{1,19})(?=[,}])")
                guard let match = expression.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
                      let range = Range(match.range(at: 1), in: text), let v = Int64(text[range]) else { throw Failure.unavailable }
                return v
            }
            let issued = try integer("issued_at"), expires = try integer("expires_at"), revision = try integer("session_revision")
            guard issued <= now, expires > issued, expires - issued <= 30, revision > 0 else { throw Failure.unavailable }
            let expected: [String: Any] = [
                "audience": origin, "delivery_commit_digest": try field("delivery_commit_digest"),
                "envelope_digest": envelope, "expires_at": expires, "issued_at": issued,
                "native_nonce": try field("native_nonce"), "protocol": "imortal-native-session-activation-v1",
                "request_digest": request, "scope": "account-session-only",
                "session_commit_digest": try field("session_commit_digest"), "session_revision": revision,
                "signer_fingerprint": NativeSessionEnvelope.digest(issuer), "subject": subject
            ]
            // Exact canonical reconstruction rejects duplicate/extra fields and
            // valid signatures over the wrong audience, scope or record binding.
            guard try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys, .withoutEscapingSlashes]) == payload,
                  currentProtectedContext() else { throw Failure.unavailable }
        } catch { throw Failure.unavailable }
    }
}
