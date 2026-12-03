import Foundation

/// Native-only one-use signed promotion check. No token, wallet/agent authority,
/// signing key or account lease is returned by this verifier.
final class NativeSessionActivation {
    struct Verified { let digest: String; let expires: Int64 }
    private let profile: NativeSessionStoreProfile
    private let subject: [String: String]
    private let request: String, envelope: String, commit: String, nonce: String
    private let revision: Int64
    private let seconds: () -> Int64
    private let ticks: () -> TimeInterval
    private let created: Int64
    private let started: TimeInterval
    private var last: Int64
    private var lastTick: TimeInterval
    private var used = false
    private var closed = false
    private let lock = NSRecursiveLock()
    init(profile: NativeSessionStoreProfile, subject: [String: String], request: String, envelope: String,
        commit: String, revision: Int64, nonce: String,
        seconds: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970) },
        ticks: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) throws {
        self.profile = profile; self.subject = try profile.subject(subject)
        guard [request, envelope, commit, nonce].allSatisfy(NativeSessionStoreProfile.hex), revision > 0 else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        self.request = request; self.envelope = envelope; self.commit = commit; self.nonce = nonce; self.revision = revision
        self.seconds = seconds; self.ticks = ticks
        let now = seconds(), tick = ticks()
        created = now; last = now; started = tick; lastTick = tick
        try checkLive()
    }
    func checkLive() throws {
        lock.lock(); defer { lock.unlock() }
        do {
            let now = seconds(), tick = ticks()
            guard !closed, created >= 0, now >= last, now >= created, now - created < 60,
                  started.isFinite, started >= 0, tick.isFinite, tick >= lastTick, tick - started < 60 else {
                throw DurableNativeSessionStore.Failure.unavailable
            }
            try profile.check()
            let after = seconds(), afterTick = ticks()
            guard !closed, after >= now, after >= last, after - created < 60, afterTick.isFinite, afterTick >= tick, afterTick >= lastTick,
                  afterTick - started < 60 else { throw DurableNativeSessionStore.Failure.unavailable }
            last = after; lastTick = afterTick
        } catch { closed = true; throw DurableNativeSessionStore.Failure.unavailable }
    }
    func requestBytes() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard !used else { throw DurableNativeSessionStore.Failure.unavailable }; try checkLive()
        let value: [String: Any] = ["protocol": "imortal-native-activation-request-v1",
            "subject": subject, "request_digest": request, "envelope_digest": envelope, "native_nonce": nonce]
        return try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
    }
    func accept(payload: Data, signature: Data) throws -> Verified {
        guard (1...4096).contains(payload.count), signature.count == 64 else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        lock.lock(); defer { lock.unlock() }
        guard !used else { throw DurableNativeSessionStore.Failure.unavailable }; used = true
        do {
            try checkLive()
            let digest = NativeSessionEnvelope.digest(Data(NativeStoredActivationEvidence.domain.utf8) + payload + signature)
            try NativeStoredActivationEvidence.verify(payload: payload, signature: signature, digest: digest,
                issuer: profile.issuer, origin: profile.origin, account: profile.account, device: profile.device,
                request: request, envelope: envelope, now: seconds(), currentProtectedContext: {
                    do { try self.profile.check(); return true } catch { return false }
                })
            guard let value = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                  let actualSubject = value["subject"] as? [String: String], actualSubject == subject,
                  value["native_nonce"] as? String == nonce, value["session_commit_digest"] as? String == commit,
                  (value["session_revision"] as? NSNumber)?.int64Value == revision,
                  let issued = (value["issued_at"] as? NSNumber)?.int64Value,
                  let expires = (value["expires_at"] as? NSNumber)?.int64Value,
                  issued >= created, expires > seconds(), expires >= created, expires - created <= 60 else {
                throw DurableNativeSessionStore.Failure.unavailable
            }
            try checkLive()
            guard seconds() < expires else { throw DurableNativeSessionStore.Failure.unavailable }
            return Verified(digest: digest, expires: expires)
        } catch { closed = true; throw DurableNativeSessionStore.Failure.unavailable }
    }
    func requireUnexpired(_ expires: Int64) throws {
        try checkLive()
        guard seconds() < expires else { close(); throw DurableNativeSessionStore.Failure.unavailable }
    }
    func close() { lock.lock(); closed = true; lock.unlock() }
    deinit { close() }
}
