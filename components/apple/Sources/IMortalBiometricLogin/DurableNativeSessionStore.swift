import Foundation
import CryptoKit
import Darwin
import CSQLite
import LocalAuthentication
import Security

/// Native encrypted pending-session storage shared by iOS and macOS.
/// Not activation, account access, server revocation or an anti-rollback witness.
/// The trusted native host supplies a private app-container directory and an
/// enrollment-specific profile digest; never accept either from a WebView.
public final class DurableNativeSessionStore {
    public enum Failure: Error { case unavailable }
    private let directory: URL
    private let profile: String
    private let enrollmentID: UUID
    private let activationProfile: NativeSessionStoreProfile?
    private let currentContext: () -> Bool
    private let lock = NSLock()
    private var poisoned = false
    private var database: URL { directory.appendingPathComponent("session.sqlite3") }
    fileprivate struct Identity: Equatable {
        let generation: Int64
        let stage: String
        let request: String
        let envelope: String
        let digest: String
    }
    private static func hex(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    private init(directory: URL, profileDigest: String, enrollmentID: UUID, activationProfile: NativeSessionStoreProfile? = nil,
        currentProtectedContext: @escaping () -> Bool) throws {
        guard directory.isFileURL, Self.hex(profileDigest),
              directory.standardizedFileURL.path == directory.resolvingSymlinksInPath().path else { throw Failure.unavailable }
        if let activationProfile {
            guard activationProfile.digest == profileDigest, activationProfile.enrollmentID == enrollmentID else { throw Failure.unavailable }
            try activationProfile.check()
        }
        self.directory = directory; profile = profileDigest; self.enrollmentID = enrollmentID
        self.activationProfile = activationProfile; currentContext = currentProtectedContext
    }
    public static func createForAuthorizedEnrollment(directory: URL, profile: NativeSessionStoreProfile) throws -> DurableNativeSessionStore {
        try createForAuthorizedEnrollment(directory: directory, profileDigest: profile.digest,
            enrollmentID: profile.enrollmentID, activationProfile: profile,
            currentProtectedContext: { do { try profile.check(); return true } catch { return false } })
    }
    public static func openExisting(directory: URL, profile: NativeSessionStoreProfile) throws -> DurableNativeSessionStore {
        try openExisting(directory: directory, profileDigest: profile.digest,
            enrollmentID: profile.enrollmentID, activationProfile: profile,
            currentProtectedContext: { do { try profile.check(); return true } catch { return false } })
    }
    /// Creates a fresh directory and database only. No hardware key creation.
    public static func createForAuthorizedEnrollment(directory: URL, profileDigest: String, enrollmentID: UUID, activationProfile: NativeSessionStoreProfile? = nil,
        currentProtectedContext: @escaping () -> Bool) throws -> DurableNativeSessionStore {
        let store = try DurableNativeSessionStore(directory: directory, profileDigest: profileDigest, enrollmentID: enrollmentID, activationProfile: activationProfile,
            currentProtectedContext: currentProtectedContext)
        guard currentProtectedContext(), mkdir(directory.path, 0o700) == 0 else { throw Failure.unavailable }
        var excluded = directory
        var values = URLResourceValues(); values.isExcludedFromBackup = true
        try excluded.setResourceValues(values)
        try store.requireNoEnrollmentSidecars()
        try store.activationProfile?.check()
        guard store.currentContext() else { throw Failure.unavailable }
        let fd = open(store.database.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Failure.unavailable }
        try Self.syncAndCloseDescriptor(fd)
        try store.transaction(initializing: true) { db in
            try NativeSqliteSchemaPolicy.create(db)
            try store.exec(db, "PRAGMA user_version=3")
            try store.exec(db, "INSERT INTO metadata VALUES(1,'\(profileDigest)',1,'\(enrollmentID.uuidString)')")
        }
        let parentFD = open(directory.deletingLastPathComponent().path, O_RDONLY | O_NOFOLLOW)
        guard parentFD >= 0 else { throw Failure.unavailable }
        try Self.syncAndCloseDescriptor(parentFD)
        try store.validate(); try store.validateSidecars()
        return store
    }
    public static func openExisting(directory: URL, profileDigest: String, enrollmentID: UUID, activationProfile: NativeSessionStoreProfile? = nil,
        currentProtectedContext: @escaping () -> Bool) throws -> DurableNativeSessionStore {
        let store = try DurableNativeSessionStore(directory: directory, profileDigest: profileDigest, enrollmentID: enrollmentID, activationProfile: activationProfile,
            currentProtectedContext: currentProtectedContext)
        try store.transaction { _ = try store.identity($0) }; return store
    }
    private func validate() throws {
        try activationProfile?.check()
        guard !poisoned, currentContext(), directory.standardizedFileURL.path == directory.resolvingSymlinksInPath().path else { throw Failure.unavailable }
        for (url, kind) in [(directory, mode_t(S_IFDIR)), (database, mode_t(S_IFREG))] {
            var info = stat()
            guard lstat(url.path, &info) == 0, info.st_mode & mode_t(S_IFMT) == kind,
                  info.st_uid == geteuid(), info.st_mode & 0o077 == 0,
                  kind == mode_t(S_IFDIR) || info.st_nlink == 1 else { throw Failure.unavailable }
        }
    }
    private func validateDirectoryMetadata() throws {
        var info=stat()
        guard lstat(directory.path,&info)==0, info.st_mode & mode_t(S_IFMT)==mode_t(S_IFDIR),
              info.st_uid==geteuid(), info.st_mode & 0o077==0 else { throw Failure.unavailable }
    }
    private func validateSidecars() throws {
        for suffix in ["-journal", "-wal", "-shm"] {
            let path = database.path + suffix
            var info = stat()
            let result = lstat(path, &info)
            if result != 0 {
                guard errno == ENOENT else { throw Failure.unavailable }
                try validateDirectoryMetadata()
                continue
            }
            guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), info.st_uid == geteuid(),
                  info.st_nlink == 1, info.st_mode & 0o077 == 0 else { throw Failure.unavailable }
        }
    }
    private func requireNoEnrollmentSidecars() throws {
        try validateDirectoryMetadata()
        for suffix in ["-journal", "-wal", "-shm"] {
            var info = stat()
            let result = lstat((database.path + suffix), &info)
            guard result != 0, errno == ENOENT else { throw Failure.unavailable }
            try validateDirectoryMetadata()
        }
    }
    private func exec(_ db: OpaquePointer, _ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw Failure.unavailable }
    }
    private static func syncAndCloseDescriptor(_ descriptor: Int32) throws {
        // Always attempt close once, even if sync failed. Never retry close:
        // an uncertain descriptor number may already have been reused.
        let synced = Darwin.fsync(descriptor)
        let closed = Darwin.close(descriptor)
        guard synced == 0, closed == 0 else { throw Failure.unavailable }
    }
    private func transaction<T>(initializing: Bool = false, _ body: (OpaquePointer) throws -> T) throws -> T {
        lock.lock(); defer { lock.unlock() }
        var db: OpaquePointer?
        do {
            try validate(); try validateSidecars()
            let opened = sqlite3_open_v2(database.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
            guard let connection = db else { throw Failure.unavailable }
            var closed = false
            defer { if !closed { _ = sqlite3_close_v2(connection) } }
            guard opened == SQLITE_OK else { throw Failure.unavailable }
            try NativeSqliteConnectionPolicy.apply(connection)
            try exec(connection, "PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF; BEGIN IMMEDIATE")
            defer { if !closed { _ = sqlite3_exec(connection, "ROLLBACK", nil, nil, nil) } }
            try NativeSqliteConnectionPolicy.verifyDeleteJournal(connection)
            if !initializing { try NativeSqliteSchemaPolicy.verify(connection); _ = try generation(connection) }
            let result = try body(connection)
            try NativeSqliteSchemaPolicy.verify(connection)
            try NativeSqliteConnectionPolicy.verifyStoreVersion(connection)
            try validate(); try validateSidecars()
            try exec(connection, "COMMIT")
            guard sqlite3_close(connection) == SQLITE_OK else { throw Failure.unavailable }
            closed = true
            let fd = open(directory.path, O_RDONLY | O_NOFOLLOW)
            guard fd >= 0 else { throw Failure.unavailable }
            try Self.syncAndCloseDescriptor(fd)
            try validate(); try validateSidecars(); return result
        } catch {
            // Cleanup may fail even after an early read/body failure.
            poisoned = true
            throw Failure.unavailable
        }
    }
    private func generation(_ db: OpaquePointer) throws -> Int64 {
        try NativeSqliteConnectionPolicy.verifyStoreVersion(db)
        // Existing schema must contain the candidate slot. Never create or reset
        // tables while opening a pre-existing enrollment.
        var candidate: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT base_generation FROM replacement WHERE id=1", -1, &candidate, nil) == SQLITE_OK else { throw Failure.unavailable }
        sqlite3_finalize(candidate)
        var query: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT profile,generation,enrollment FROM metadata WHERE id=1", -1, &query, nil) == SQLITE_OK else { throw Failure.unavailable }
        defer { sqlite3_finalize(query) }
        guard sqlite3_step(query) == SQLITE_ROW,
              try NativeSqliteRecordValue.text(query, 0, bytes: 64...64) == profile,
              try NativeSqliteRecordValue.text(query, 2, bytes: 36...36) == enrollmentID.uuidString else { throw Failure.unavailable }
        let value = try NativeSqliteRecordValue.integer(query, 1)
        guard value > 0, value < Int64.max, sqlite3_step(query) == SQLITE_DONE else { throw Failure.unavailable }
        return value
    }
    private func identity(_ db: OpaquePointer) throws -> Identity? {
        let revision = try generation(db)
        var query: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT request,envelope,digest,ciphertext,stage,activation,activation_signature,activation_digest FROM credential WHERE id=1", -1, &query, nil) == SQLITE_OK else { throw Failure.unavailable }
        defer { sqlite3_finalize(query) }
        let result = sqlite3_step(query)
        if result == SQLITE_DONE { return nil }
        guard result == SQLITE_ROW else { throw Failure.unavailable }
        let request = try NativeSqliteRecordValue.text(query, 0, bytes: 64...64)
        let envelope = try NativeSqliteRecordValue.text(query, 1, bytes: 64...64)
        let digest = try NativeSqliteRecordValue.text(query, 2, bytes: 64...64)
        let stage = try NativeSqliteRecordValue.text(query, 4, bytes: 1...20)
        let ciphertext = try NativeSqliteRecordValue.blob(query, 3, bytes: 1...18000)
        guard ["pending", "ack-preparing", "ack-prepared", "activating", "active"].contains(stage), Self.hex(request), Self.hex(envelope), Self.hex(digest),
              NativeSessionEnvelope.digest(ciphertext) == digest else { throw Failure.unavailable }
        if stage == "active" {
            guard let pinned = activationProfile else { throw Failure.unavailable }
            let payload = try NativeSqliteRecordValue.blob(query, 5, bytes: 1...4096)
            let signature = try NativeSqliteRecordValue.blob(query, 6, bytes: 64...64)
            let receipt = try NativeSqliteRecordValue.text(query, 7, bytes: 64...64)
            try NativeStoredActivationEvidence.verify(payload: payload,
                signature: signature, digest: receipt, issuer: pinned.issuer,
                origin: pinned.origin, account: pinned.account, device: pinned.device, request: request, envelope: envelope,
                now: Int64(Date().timeIntervalSince1970), currentProtectedContext: { do { try pinned.check(); return true } catch { return false } })
        } else {
            guard (5...7).allSatisfy({ sqlite3_column_type(query, Int32($0)) == SQLITE_NULL }) else { throw Failure.unavailable }
        }
        guard sqlite3_step(query) == SQLITE_DONE else { throw Failure.unavailable }
        return Identity(generation: revision, stage: stage, request: request, envelope: envelope, digest: digest)
    }
    public func stagePending(_ record: NativeSessionRecipient.PendingRecord) throws {
        guard record.enrollmentID == enrollmentID else { throw Failure.unavailable }
        try stageEncryptedPending(record.encryptedBytes, request: record.requestDigest, envelope: record.envelopeDigest)
    }
    // Internal fixture seam: only encrypted bytes, never an active-session flag.
    func stageEncryptedPending(_ encrypted: Data, request: String, envelope: String) throws {
        guard Self.hex(request), Self.hex(envelope), (1...18000).contains(encrypted.count) else { throw Failure.unavailable }
        let digest = NativeSessionEnvelope.digest(encrypted)
        try transaction { db in
            guard try identity(db) == nil else { throw Failure.unavailable }
            // All interpolated values are strictly bounded hexadecimal strings.
            let ciphertext = encrypted.map { String(format: "%02x", $0) }.joined()
            try exec(db, "INSERT INTO credential(id,request,envelope,ciphertext,digest,stage) VALUES(1,'\(request)','\(envelope)',X'\(ciphertext)','\(digest)','pending')")
            try exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1")
        }
    }
    /// Internal pipeline only. No promotion, acknowledgement or account grant.
    func prepareReplacementStaging() throws -> ReplacementStagingOperation {
        let captured = try transaction { db -> Identity in
            guard let active = try identity(db), active.stage == "active" else { throw Failure.unavailable }
            return active
        }
        return ReplacementStagingOperation(store: self, identity: captured)
    }
    final class ReplacementStagingOperation: CustomStringConvertible, CustomDebugStringConvertible {
        private let store: DurableNativeSessionStore
        private let identity: Identity
        private let lock = NSLock()
        private var used = false
        private var closed = false
        private func checkOpen() throws {
            lock.lock(); defer { lock.unlock() }
            guard !closed else { throw Failure.unavailable }
        }
        fileprivate init(store: DurableNativeSessionStore, identity: Identity) { self.store = store; self.identity = identity }
        func stage(_ record: NativeSessionRecipient.PendingRecord) throws {
            guard record.enrollmentID == store.enrollmentID else { close(); throw Failure.unavailable }
            try stageEncrypted(record.encryptedBytes, request: record.requestDigest, envelope: record.envelopeDigest)
        }
        // Module-only synthetic encrypted-record seam; not a public token API.
        func stageEncrypted(_ encrypted: Data, request: String, envelope: String) throws {
            lock.lock(); let allowed = !used && !closed; used = true; lock.unlock()
            defer { close() }
            guard allowed, valid(request), valid(envelope), request != identity.request,
                  envelope != identity.envelope, (1...18000).contains(encrypted.count) else { throw Failure.unavailable }
            let digest = NativeSessionEnvelope.digest(encrypted)
            var attempted = false
            do {
              try checkOpen()
              try store.transaction { db in
                try checkOpen()
                guard try store.identity(db) == identity, identity.stage == "active" else { throw Failure.unavailable }
                var query: OpaquePointer?
                guard sqlite3_prepare_v2(db, "SELECT base_generation FROM replacement WHERE id=1", -1, &query, nil) == SQLITE_OK else { throw Failure.unavailable }
                defer { sqlite3_finalize(query) }
                let result = sqlite3_step(query)
                if result == SQLITE_ROW {
                    guard try NativeSqliteRecordValue.integer(query, 0) < identity.generation, sqlite3_step(query) == SQLITE_DONE else { throw Failure.unavailable }
                } else { guard result == SQLITE_DONE else { throw Failure.unavailable } }
                let cipher = encrypted.map { String(format: "%02x", $0) }.joined()
                // Identity/request strings are validated hex; generation is Int64.
                try checkOpen(); attempted = true
                try store.exec(db, "INSERT INTO replacement VALUES(1,\(identity.generation),'pending','\(identity.request)','\(identity.envelope)','\(identity.digest)','\(request)','\(envelope)',X'\(cipher)','\(digest)') ON CONFLICT(id) DO UPDATE SET base_generation=excluded.base_generation,stage='pending',base_request=excluded.base_request,base_envelope=excluded.base_envelope,base_digest=excluded.base_digest,request=excluded.request,envelope=excluded.envelope,ciphertext=excluded.ciphertext,digest=excluded.digest WHERE replacement.base_generation < excluded.base_generation")
                guard sqlite3_changes(db) == 1, try store.identity(db) == identity else { throw Failure.unavailable }
                try checkOpen()
              }
              try checkOpen()
            } catch {
                if attempted { store.lock.lock(); store.poisoned = true; store.lock.unlock() }
                throw Failure.unavailable
            }
        }
        private func valid(_ value: String) -> Bool { DurableNativeSessionStore.hex(value) }
        func close() { lock.lock(); closed = true; used = true; lock.unlock() }
        var description: String { "NativeReplacementStagingOperation [redacted]" }
        var debugDescription: String { description }
    }
    private func replacementIdentity(_ db: OpaquePointer) throws -> Identity {
        guard let active = try identity(db), active.stage == "active" else { throw Failure.unavailable }
        var query: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT base_generation,base_request,base_envelope,base_digest,stage,request,envelope,digest,length(ciphertext),ciphertext FROM replacement WHERE id=1", -1, &query, nil) == SQLITE_OK else { throw Failure.unavailable }
        defer { sqlite3_finalize(query) }
        guard sqlite3_step(query) == SQLITE_ROW, try NativeSqliteRecordValue.integer(query, 0) == active.generation else { throw Failure.unavailable }
        func text(_ column: Int32) throws -> String {
            try NativeSqliteRecordValue.text(query, column, bytes: column == 4 ? 1...20 : 64...64)
        }
        guard try text(1) == active.request, try text(2) == active.envelope, try text(3) == active.digest else { throw Failure.unavailable }
        let stage = try text(4), request = try text(5), envelope = try text(6), digest = try text(7)
        guard ["pending", "ack-preparing", "ack-prepared"].contains(stage), Self.hex(request), Self.hex(envelope), Self.hex(digest),
              request != active.request, envelope != active.envelope,
              try NativeSessionEnvelope.digest(NativeSqliteRecordValue.blob(query, 9, bytes: 1...18000)) == digest,
              sqlite3_step(query) == SQLITE_DONE else { throw Failure.unavailable }
        return Identity(generation: active.generation, stage: stage, request: request, envelope: envelope, digest: digest)
    }
    func prepareReplacementAcknowledgement(using storage: SessionProtection) throws -> AcknowledgementOperation {
        try prepareReplacementAcknowledgement(enrollmentID: storage.enrollmentID,
            decrypt: { bytes, authorize, register in
                try storage.unprotectForAcknowledgement(bytes, authorize: authorize, registerContext: register)
            })
    }
    // Module-only fixture seam. Production always uses the enrolled Enclave key.
    func prepareReplacementAcknowledgement(enrollmentID: UUID, decrypt: @escaping PendingDecrypt,
        ticks: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        seconds: @escaping () -> TimeInterval = { Date().timeIntervalSince1970 }) throws -> AcknowledgementOperation {
        guard enrollmentID == self.enrollmentID else { throw Failure.unavailable }
        let reserved = try transaction { db -> Identity in
            let candidate = try replacementIdentity(db)
            guard candidate.stage == "pending" else { throw Failure.unavailable }
            try exec(db, "UPDATE replacement SET stage='ack-preparing' WHERE id=1")
            return try replacementIdentity(db)
        }
        return try AcknowledgementOperation(store: self, identity: reserved, decrypt: decrypt, replacement: true, ticks: ticks, seconds: seconds)
    }
    typealias PendingDecrypt = (Data, () throws -> Void, (LAContext) throws -> Void) throws -> Data
    /// Internal renewal path only. ack-preparing is a permanently burned
    /// reservation after this point; reopening cannot replay this ACK/activation.
    func beginReplacementActivation(subject: [String: String], sessionCommitDigest: String,
        sessionRevision: Int64) throws -> ReplacementActivationOperation {
        try beginReplacementActivationAttempt(subject: subject, sessionCommitDigest: sessionCommitDigest,
            sessionRevision: sessionRevision, recovery: false)
    }
    /// Fresh signed server receipt and nonce only. Does not reset/replay the
    /// burned reservation, regenerate an ACK, or export a credential.
    func beginReplacementActivationRecovery(subject: [String: String], sessionCommitDigest: String,
        sessionRevision: Int64) throws -> ReplacementActivationOperation {
        try beginReplacementActivationAttempt(subject: subject, sessionCommitDigest: sessionCommitDigest,
            sessionRevision: sessionRevision, recovery: true)
    }
    private func beginReplacementActivationAttempt(subject: [String: String], sessionCommitDigest: String,
        sessionRevision: Int64, recovery: Bool) throws -> ReplacementActivationOperation {
        guard let pinned = activationProfile, Self.hex(sessionCommitDigest), sessionRevision > 1 else { throw Failure.unavailable }
        let bound = try pinned.subject(subject)
        let reserved = try transaction { db -> Identity in
            let candidate = try replacementIdentity(db)
            if recovery {
                guard candidate.stage == "ack-preparing" else { throw Failure.unavailable }
            } else {
                guard candidate.stage == "ack-prepared" else { throw Failure.unavailable }
                try exec(db, "UPDATE replacement SET stage='ack-preparing' WHERE id=1")
            }
            return try replacementIdentity(db)
        }
        var random = Data(count: 32)
        guard random.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }) == errSecSuccess else { throw Failure.unavailable }
        let nonce = random.map { String(format: "%02x", $0) }.joined()
        let verifier = try NativeSessionActivation(profile: pinned, subject: bound, request: reserved.request,
            envelope: reserved.envelope, commit: sessionCommitDigest, revision: sessionRevision, nonce: nonce)
        return ReplacementActivationOperation(store: self, identity: reserved, profile: pinned, verifier: verifier)
    }
    final class ReplacementActivationOperation: CustomStringConvertible, CustomDebugStringConvertible {
        private let store: DurableNativeSessionStore
        private let identity: Identity
        private let profile: NativeSessionStoreProfile
        private let verifier: NativeSessionActivation
        private let lock = NSLock()
        private var used = false, closed = false
        fileprivate init(store: DurableNativeSessionStore, identity: Identity, profile: NativeSessionStoreProfile, verifier: NativeSessionActivation) {
            self.store = store; self.identity = identity; self.profile = profile; self.verifier = verifier
        }
        private func checkOpen() throws {
            lock.lock(); defer { lock.unlock() }
            guard !closed else { throw Failure.unavailable }
        }
        func requestBytes() throws -> Data {
            lock.lock(); let allowed = !closed && !used; lock.unlock()
            guard allowed else { throw Failure.unavailable }
            try store.transaction { db in guard try store.replacementIdentity(db) == identity else { throw Failure.unavailable } }
            let bytes = try verifier.requestBytes(); try checkOpen(); return bytes
        }
        func complete(payload: Data, signature: Data) throws {
            lock.lock(); let allowed = !closed && !used; used = true; lock.unlock()
            guard allowed else { throw Failure.unavailable }
            defer { close() }
            do {
                try checkOpen()
                guard (1...4096).contains(payload.count), signature.count == 64 else { throw Failure.unavailable }
                let exactPayload = payload.withUnsafeBytes { Data($0) }
                let exactSignature = signature.withUnsafeBytes { Data($0) }
                let verified = try verifier.accept(payload: exactPayload, signature: exactSignature)
                try store.transaction { db in
                    try checkOpen(); try verifier.requireUnexpired(verified.expires)
                    guard try store.replacementIdentity(db) == identity, let active = try store.identity(db) else { throw Failure.unavailable }
                    var query: OpaquePointer?
                    guard sqlite3_prepare_v2(db, "SELECT activation,activation_signature,activation_digest FROM credential WHERE id=1", -1, &query, nil) == SQLITE_OK else { throw Failure.unavailable }
                    defer { sqlite3_finalize(query) }
                    guard sqlite3_step(query) == SQLITE_ROW else { throw Failure.unavailable }
                    let before = NativeSessionReplacementEvidence.Receipt(request: active.request, envelope: active.envelope,
                        payload: try NativeSqliteRecordValue.blob(query, 0, bytes: 1...4096),
                        signature: try NativeSqliteRecordValue.blob(query, 1, bytes: 64...64),
                        digest: try NativeSqliteRecordValue.text(query, 2, bytes: 64...64))
                    guard sqlite3_step(query) == SQLITE_DONE else { throw Failure.unavailable }
                    try NativeSessionReplacementEvidence.verify(profile: profile, current: before,
                        replacement: .init(request: identity.request, envelope: identity.envelope, payload: exactPayload,
                            signature: exactSignature, digest: verified.digest), now: Int64(Date().timeIntervalSince1970))
                    let p = exactPayload.map { String(format: "%02x", $0) }.joined()
                    let s = exactSignature.map { String(format: "%02x", $0) }.joined()
                    try store.exec(db, "UPDATE credential SET request='\(identity.request)',envelope='\(identity.envelope)',ciphertext=(SELECT ciphertext FROM replacement WHERE id=1),digest='\(identity.digest)',stage='active',activation=X'\(p)',activation_signature=X'\(s)',activation_digest='\(verified.digest)' WHERE id=1")
                    try store.exec(db, "DELETE FROM replacement WHERE id=1")
                    try store.exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1")
                    guard let next = try store.identity(db), next.generation == identity.generation + 1,
                          next.request == identity.request, next.envelope == identity.envelope else { throw Failure.unavailable }
                    try checkOpen(); try verifier.requireUnexpired(verified.expires)
                }
                try checkOpen(); try verifier.requireUnexpired(verified.expires)
            } catch {
                store.lock.lock(); store.poisoned = true; store.lock.unlock()
                throw Failure.unavailable
            }
        }
        func close() { lock.lock(); closed = true; used = true; lock.unlock(); verifier.close() }
        var description: String { "NativeReplacementActivationOperation [redacted]" }
        var debugDescription: String { description }
        deinit { close() }
    }
    public struct DeliveryReceipt: CustomStringConvertible, CustomDebugStringConvertible {
        public let requestDigest: String
        public let envelopeDigest: String
        public let acknowledgement: String
        public var description: String { "NativeDeliveryReceipt [redacted]" }
        public var debugDescription: String { description }
    }
    /// Call off the main thread. The reserved attempt stays burned on failure;
    /// never reset it or resend an uncertain server acknowledgement write.
    public func prepareAcknowledgement(using storage: SessionProtection) throws -> AcknowledgementOperation {
        try prepareAcknowledgement(enrollmentID: storage.enrollmentID,
            decrypt: { bytes, authorize, register in
                try storage.unprotectForAcknowledgement(bytes, authorize: authorize, registerContext: register)
            })
    }
    // Module-only software fixture seam; no public decrypt callback or token API.
    func prepareAcknowledgement(enrollmentID: UUID, decrypt: @escaping PendingDecrypt,
        ticks: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        seconds: @escaping () -> TimeInterval = { Date().timeIntervalSince1970 }) throws -> AcknowledgementOperation {
        guard enrollmentID == self.enrollmentID else { throw Failure.unavailable }
        let reserved = try transaction { db -> Identity in
            guard let pending = try identity(db), pending.stage == "pending" else { throw Failure.unavailable }
            try exec(db, "UPDATE credential SET stage='ack-preparing' WHERE id=1")
            try exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1")
            guard let next = try identity(db) else { throw Failure.unavailable }; return next
        }
        return try AcknowledgementOperation(store: self, identity: reserved, decrypt: decrypt, ticks: ticks, seconds: seconds)
    }
    public final class AcknowledgementOperation: CustomStringConvertible, CustomDebugStringConvertible {
        private let store: DurableNativeSessionStore
        private let identity: Identity
        private let decrypt: PendingDecrypt
        private let replacement: Bool
        private let ticks: () -> TimeInterval
        private let seconds: () -> TimeInterval
        private let wallStarted: TimeInterval
        private var lastWall: TimeInterval
        private let started: TimeInterval
        private var last: TimeInterval
        private let lock = NSLock()
        private var used = false
        private var closed = false
        private var context: LAContext?
        fileprivate init(store: DurableNativeSessionStore, identity: Identity, decrypt: @escaping PendingDecrypt, replacement: Bool = false,
            ticks: @escaping () -> TimeInterval, seconds: @escaping () -> TimeInterval) throws {
            self.store = store; self.identity = identity; self.decrypt = decrypt; self.replacement = replacement; self.ticks = ticks; self.seconds = seconds
            let now = ticks(), wall = seconds(); started = now; last = now; wallStarted = wall; lastWall = wall
            guard now.isFinite, now >= 0, wall.isFinite, wall >= 0 else { throw Failure.unavailable }
        }
        private func checkWindow() throws {
            lock.lock(); defer { lock.unlock() }
            let now = ticks(), wall = seconds()
            guard !closed, now.isFinite, now >= last, now - started < 60,
                  wall.isFinite, wall >= lastWall, wall - wallStarted < 60 else { throw Failure.unavailable }
            last = now; lastWall = wall
        }
        private var table: String { replacement ? "replacement" : "credential" }
        private func currentIdentity(_ db: OpaquePointer) throws -> Identity? {
            if replacement { return try store.replacementIdentity(db) }
            return try store.identity(db)
        }
        private func checkCurrent() throws {
            try checkWindow()
            try store.transaction { db in
                guard try currentIdentity(db) == identity else { throw Failure.unavailable }
            }
            try checkWindow()
        }
        public func complete() throws -> DeliveryReceipt {
            lock.lock(); let allowed = !used && !closed; used = true; lock.unlock()
            guard allowed else { throw Failure.unavailable }
            var plaintext = Data()
            defer { plaintext.resetBytes(in: plaintext.startIndex..<plaintext.endIndex); close() }
            do {
                try checkCurrent()
                let encrypted: Data = try store.transaction { db in
                    guard try currentIdentity(db) == identity else { throw Failure.unavailable }
                    var query: OpaquePointer?
                    guard sqlite3_prepare_v2(db, "SELECT ciphertext FROM \(table) WHERE id=1", -1, &query, nil) == SQLITE_OK else { throw Failure.unavailable }
                    defer { sqlite3_finalize(query) }
                    guard sqlite3_step(query) == SQLITE_ROW else { throw Failure.unavailable }
                    let result = try NativeSqliteRecordValue.blob(query, 0, bytes: 1...18000)
                    guard NativeSessionEnvelope.digest(result) == identity.digest, sqlite3_step(query) == SQLITE_DONE else { throw Failure.unavailable }
                    return result
                }
                plaintext = try decrypt(encrypted, { try self.checkCurrent() }, { context in
                    self.lock.lock(); let live = !self.closed
                    if live { self.context = context }
                    self.lock.unlock()
                    guard live else { context.invalidate(); throw Failure.unavailable }
                })
                try checkCurrent()
                let mac = try NativePendingRecordEnvelope.acknowledge(record: plaintext,
                    request: identity.request, envelope: identity.envelope)
                let prepared = try store.transaction { db -> Identity in
                    try checkWindow()
                    guard try currentIdentity(db) == identity else { throw Failure.unavailable }
                    try store.exec(db, "UPDATE \(table) SET stage='ack-prepared' WHERE id=1")
                    if !replacement { try store.exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1") }
                    guard let result = try currentIdentity(db) else { throw Failure.unavailable }; return result
                }
                try store.transaction { db in
                    guard try currentIdentity(db) == prepared else { throw Failure.unavailable }
                }
                try checkWindow()
                return DeliveryReceipt(requestDigest: identity.request, envelopeDigest: identity.envelope, acknowledgement: mac)
            } catch { throw Failure.unavailable }
        }
        public func close() {
            lock.lock(); closed = true; let active = context; context = nil; lock.unlock()
            active?.invalidate()
        }
        public var description: String { "NativeAcknowledgementOperation [redacted]" }
        public var debugDescription: String { description }
        deinit { close() }
    }
    /// Starts local promotion only after durable acknowledgement preparation.
    /// The server must independently commit ACK and sign the exact nonce/subject.
    public func beginActivation(subject: [String: String], sessionCommitDigest: String,
        sessionRevision: Int64) throws -> ActivationOperation {
        guard let pinned = activationProfile, NativeSessionStoreProfile.hex(sessionCommitDigest), sessionRevision > 0 else { throw Failure.unavailable }
        let bound = try pinned.subject(subject)
        let reserved = try transaction { db -> Identity in
            guard let pending = try identity(db), pending.stage == "ack-prepared" else { throw Failure.unavailable }
            try exec(db, "UPDATE credential SET stage='activating' WHERE id=1")
            try exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1")
            guard let next = try identity(db) else { throw Failure.unavailable }; return next
        }
        var random = Data(count: 32)
        let status = random.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw Failure.unavailable }
        let nonce = random.map { String(format: "%02x", $0) }.joined()
        let verifier = try NativeSessionActivation(profile: pinned, subject: bound, request: reserved.request,
            envelope: reserved.envelope, commit: sessionCommitDigest, revision: sessionRevision, nonce: nonce)
        return ActivationOperation(store: self, identity: reserved, verifier: verifier)
    }
    public final class ActivationOperation: CustomStringConvertible, CustomDebugStringConvertible {
        private let store: DurableNativeSessionStore
        private let identity: Identity
        private let verifier: NativeSessionActivation
        private let lock = NSLock()
        private var used = false
        private var closed = false
        fileprivate init(store: DurableNativeSessionStore, identity: Identity, verifier: NativeSessionActivation) {
            self.store = store; self.identity = identity; self.verifier = verifier
        }
        private func checkOpen() throws {
            lock.lock(); defer { lock.unlock() }
            guard !closed else { throw Failure.unavailable }
        }
        public func requestBytes() throws -> Data {
            lock.lock(); let allowed = !closed && !used; lock.unlock()
            guard allowed else { throw Failure.unavailable }
            try store.transaction { db in guard try store.identity(db) == identity else { throw Failure.unavailable } }
            let bytes = try verifier.requestBytes(); try checkOpen(); return bytes
        }
        public func complete(payload: Data, signature: Data) throws {
            lock.lock(); let allowed = !closed && !used; used = true; lock.unlock()
            guard allowed else { throw Failure.unavailable }
            defer { close() }
            var attempted = false
            do {
                try checkOpen()
                guard (1...4096).contains(payload.count), signature.count == 64 else { throw Failure.unavailable }
                let exactPayload = payload.withUnsafeBytes { Data($0) }
                let exactSignature = signature.withUnsafeBytes { Data($0) }
                let verified = try verifier.accept(payload: exactPayload, signature: exactSignature)
                let bytes = exactPayload.map { String(format: "%02x", $0) }.joined()
                let proof = exactSignature.map { String(format: "%02x", $0) }.joined()
                try store.transaction { db in
                    try checkOpen(); try verifier.requireUnexpired(verified.expires)
                    guard try store.identity(db) == identity else { throw Failure.unavailable }
                    attempted = true
                    try store.exec(db, "UPDATE credential SET stage='active',activation=X'\(bytes)',activation_signature=X'\(proof)',activation_digest='\(verified.digest)' WHERE id=1")
                    try store.exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1")
                    guard try store.identity(db)?.stage == "active" else { throw Failure.unavailable }
                    try verifier.requireUnexpired(verified.expires); try checkOpen()
                }
                try checkOpen(); try verifier.requireUnexpired(verified.expires)
            } catch {
                if attempted { store.lock.lock(); store.poisoned = true; store.lock.unlock() }
                throw Failure.unavailable
            }
        }
        public func close() { lock.lock(); closed = true; lock.unlock(); verifier.close() }
        public var description: String { "NativeActivationOperation [redacted]" }
        public var debugDescription: String { description }
        deinit { close() }
    }
    public func prepareLocalLogout() throws -> LocalLogoutOperation {
        let captured = try transaction { try identity($0) }
        return LocalLogoutOperation { [self] in
            try transaction { db in
                guard let expected = captured, let current = try identity(db),
                      expected == current else { return false }
                try exec(db, "DELETE FROM replacement WHERE id=1"); try exec(db, "DELETE FROM credential WHERE id=1")
                try exec(db, "UPDATE metadata SET generation=generation+1 WHERE id=1")
                return true
            }
        }
    }
    public final class LocalLogoutOperation: CustomStringConvertible, CustomDebugStringConvertible {
        private let lock = NSLock()
        private var action: (() throws -> Bool)?
        fileprivate init(_ action: @escaping () throws -> Bool) { self.action = action }
        public func complete() throws -> Bool {
            lock.lock(); let next = action; action = nil; lock.unlock()
            guard let next else { throw Failure.unavailable }; return try next()
        }
        public func close() { lock.lock(); action = nil; lock.unlock() }
        public var description: String { "NativeLocalLogoutOperation [redacted]" }
        public var debugDescription: String { description }
        deinit { close() }
    }
}
