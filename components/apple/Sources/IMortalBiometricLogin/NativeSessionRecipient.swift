import Foundation
import CryptoKit
import LocalAuthentication
import Security

/// iOS/macOS native-only recipient proof. Existing Secure Enclave identity only;
/// not a WebView bridge, durable activation store or transaction authority.
public final class NativeSessionRecipient {
    public enum Failure: Error { case unavailable }
    private let operation = NSLock()
    private let state = NSLock()
    private var closed = false
    private var attempted = false
    private var proofCompleted = false
    private var deliveryAttempted = false
    private var recipient: P256.KeyAgreement.PrivateKey?
    private var activeContext: LAContext?
    private let request: Data
    private let fingerprint: String
    private let expiresAt: Int64
    private let channel: () -> Bool
    private let seconds: () -> Int64
    private let ticks: () -> TimeInterval
    private var last: Int64
    private let started: TimeInterval
    private var lastTick: TimeInterval

    public convenience init(subject: [String: String], sessionCommitDigest: String,
                            deviceFingerprint: String, expiresAt: Int64,
                            currentAttestedChannel: @escaping () -> Bool) throws {
        try self.init(subject: subject, commit: sessionCommitDigest,
            fingerprint: deviceFingerprint, expiresAt: expiresAt, channel: currentAttestedChannel,
            seconds: { Int64(Date().timeIntervalSince1970) }, ticks: { ProcessInfo.processInfo.systemUptime })
    }
    // Native clock injection for module tests, never browser JSON.
    init(subject: [String: String], commit: String, fingerprint: String, expiresAt: Int64,
         channel: @escaping () -> Bool, seconds: @escaping () -> Int64,
         ticks: @escaping () -> TimeInterval) throws {
        let names: Set<String> = ["account_ref", "device_ref", "session_ref", "grant_ref"]
        let isHex: (String) -> Bool = { value in
            value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        let now = seconds(); let tick = ticks()
        guard Set(subject.keys) == names, subject.values.allSatisfy(isHex), isHex(commit), isHex(fingerprint),
              now >= 0, expiresAt > now, expiresAt - now <= 60, tick.isFinite, tick >= 0 else { throw Failure.unavailable }
        let key = P256.KeyAgreement.PrivateKey()
        recipient = key; self.fingerprint = fingerprint; self.expiresAt = expiresAt
        self.channel = channel; self.seconds = seconds; self.ticks = ticks
        last = now; started = tick; lastTick = tick
        var random = Data(count: 32)
        let status = random.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
        }
        guard status == errSecSuccess else { throw Failure.unavailable }
        let nonce = random.map { String(format: "%02x", $0) }.joined()
        let value: [String: Any] = ["protocol": "imortal-native-session-recipient-v1", "subject": subject,
            "session_commit_digest": commit, "device_fingerprint": fingerprint,
            "recipient_spki": key.publicKey.derRepresentation.base64EncodedString(),
            "recipient_nonce": nonce, "expires_at": expiresAt]
        request = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
        try check()
    }
    private func check() throws {
        let now = seconds(); let tick = ticks()
        state.lock()
        let before = !closed && now >= last && now < expiresAt && tick.isFinite && tick >= lastTick && tick - started < 60
        state.unlock()
        guard before, channel() else { close(); throw Failure.unavailable }
        let after = seconds(); let afterTick = ticks()
        state.lock()
        let valid = !closed && after >= now && after >= last && after < expiresAt && afterTick.isFinite && afterTick >= tick && afterTick >= lastTick && afterTick - started < 60
        if valid { last = after; lastTick = afterTick }
        state.unlock()
        guard valid else { close(); throw Failure.unavailable }
    }
    public func requestBytes() throws -> Data { try check(); let result = request; try check(); return result }
    /// Retired original-registration proof entry point. Always closes and denies;
    /// a separately enrolled authentication role must use a versioned protocol.
    public func signRecipient(using key: RegistrationDeviceKey) throws -> Data {
        // Original registration identities never authenticate or sign.
        close()
        throw Failure.unavailable
    }
    public struct PendingRecord: CustomStringConvertible, CustomDebugStringConvertible {
        public let encryptedBytes: Data
        public let requestDigest: String
        public let envelopeDigest: String
        let enrollmentID: UUID
        public var description: String { "NativePendingSessionRecord [redacted]" }
        public var debugDescription: String { description }
        // No public initializer, plaintext token, acknowledgement or active flag.
    }
    /// Call off the main thread. Produces encrypted pending material only.
    /// Caller MUST durably stage and verify separate issuer activation later.
    public func protectDelivery(_ wire: Data, using storage: SessionProtection) throws -> PendingRecord {
        guard operation.try() else { throw Failure.unavailable }
        defer { operation.unlock() }
        state.lock()
        let allowed = !closed && proofCompleted && !deliveryAttempted
        if allowed { deliveryAttempted = true }
        let key = recipient
        state.unlock()
        guard allowed, let key else { throw Failure.unavailable }
        defer { close() }
        do {
            try check()
            var token = try NativeSessionEnvelope.decrypt(wire, request: request, key: key)
            defer { token.resetBytes(in: token.startIndex..<token.endIndex) }
            try check()
            var record = try NativePendingRecordEnvelope.pack(request: NativeSessionEnvelope.digest(request),
                envelope: NativeSessionEnvelope.digest(wire), token: token)
            defer { record.resetBytes(in: record.startIndex..<record.endIndex) }
            var encrypted = try storage.protect(record)
            defer { encrypted.resetBytes(in: encrypted.startIndex..<encrypted.endIndex) }
            try check()
            return PendingRecord(encryptedBytes: Data(encrypted),
                requestDigest: NativeSessionEnvelope.digest(request), envelopeDigest: NativeSessionEnvelope.digest(wire),
                enrollmentID: storage.enrollmentID)
        } catch { throw Failure.unavailable }
    }
    public func close() {
        state.lock(); closed = true; recipient = nil
        let context = activeContext; activeContext = nil; state.unlock()
        context?.invalidate()
    }
    deinit { close() }
}
