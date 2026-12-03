import Foundation

/// Internal signed-evidence precondition only. No storage mutation, activation or
/// account authority. Live nonce/channel, exact generation CAS and current server
/// authorization remain required before a future replacement may be installed.
enum NativeSessionReplacementEvidence {
    struct Receipt: CustomStringConvertible, CustomDebugStringConvertible {
        let request: String, envelope: String, payload: Data, signature: Data, digest: String
        var description: String { "NativeReplacementReceipt [redacted]" }
        var debugDescription: String { description }
    }
    static func verify(profile: NativeSessionStoreProfile, current: Receipt,
        replacement: Receipt, now: Int64) throws {
        do {
            try profile.check()
            for receipt in [current, replacement] {
                try NativeStoredActivationEvidence.verify(payload: receipt.payload, signature: receipt.signature,
                    digest: receipt.digest, issuer: profile.issuer, origin: profile.origin,
                    account: profile.account, device: profile.device, request: receipt.request,
                    envelope: receipt.envelope, now: now, currentProtectedContext: {
                        do { try profile.check(); return true } catch { return false }
                    })
            }
            // Both payloads have already passed exact canonical verification.
            guard let old = try JSONSerialization.jsonObject(with: current.payload) as? [String: Any],
                  let next = try JSONSerialization.jsonObject(with: replacement.payload) as? [String: Any],
                  let oldSubject = old["subject"] as? [String: String],
                  let nextSubject = next["subject"] as? [String: String], oldSubject == nextSubject else {
                throw NativeStoredActivationEvidence.Failure.unavailable
            }
            func integer(_ value: [String: Any], _ name: String) throws -> Int64 {
                guard let n = value[name] as? NSNumber else { throw NativeStoredActivationEvidence.Failure.unavailable }
                return n.int64Value
            }
            let revision = try integer(old, "session_revision")
            guard revision < Int64.max, try integer(next, "session_revision") == revision + 1,
                  try integer(next, "issued_at") >= integer(old, "issued_at"),
                  try integer(next, "expires_at") > now, current.digest != replacement.digest else {
                throw NativeStoredActivationEvidence.Failure.unavailable
            }
            for name in ["request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest", "native_nonce"] {
                guard let before = old[name] as? String, let after = next[name] as? String, before != after else {
                    throw NativeStoredActivationEvidence.Failure.unavailable
                }
            }
            try profile.check()
        } catch { throw NativeStoredActivationEvidence.Failure.unavailable }
    }
}
