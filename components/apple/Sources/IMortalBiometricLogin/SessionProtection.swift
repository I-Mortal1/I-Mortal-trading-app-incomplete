import Foundation
import LocalAuthentication
import Security

/// Session-record encryption only. Separate from registration/wallet signing keys.
/// Both iOS and macOS require a Secure Enclave and enrolled biometrics; no fallback.
/// Does not implement durable pending-to-active storage or authorize account access.
public final class SessionProtection {
    public enum Failure: Error { case unavailable, invalidRecord, existingKey, security(OSStatus) }
    let enrollmentID: UUID
    private let tag: Data
    private let prefix: Data
    private let algorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    public init(registrationID: UUID) {
        enrollmentID = registrationID
        tag = Data("com.imortal.session.storage.\(registrationID.uuidString)".utf8)
        prefix = Data("I-MORTAL:SESSION-STORAGE:V1\n\(registrationID.uuidString)\n".utf8)
    }
    public func createForAuthorizedEnrollment() throws {
        try requireEnrollment()
        try DeviceOperationAdmission.requireEnrollment()
        let context = try biometricContext()
        defer { context.invalidate() }
        var existing = query(context)
        existing[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        var result: CFTypeRef?
        let status = SecItemCopyMatching(existing as CFDictionary, &result)
        guard status == errSecItemNotFound else {
            if status == errSecSuccess || status == errSecInteractionNotAllowed { throw Failure.existingKey }
            throw Failure.security(status)
        }
        // Atomic Keychain reservation prevents concurrent callers creating two
        // Enclave keys with the same application tag. Failed attempts remain
        // reserved for explicit enrollment recovery, never delete-and-retry.
        let reservation: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.imortal.session.storage.enrollment",
            kSecAttrAccount as String: String(decoding: tag, as: UTF8.self),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
            kSecValueData as String: tag
        ]
        let reserved = SecItemAdd(reservation as CFDictionary, nil)
        guard reserved == errSecSuccess else {
            if reserved == errSecDuplicateItem { throw Failure.existingKey }
            throw Failure.security(reserved)
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error)
        else { throw Failure.unavailable }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access
            ]
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw Failure.unavailable
        }
        // Unsupported hardware/algorithm stays blocked. Never replace an existing key.
        guard SecKeyIsAlgorithmSupported(key, .decrypt, algorithm) else { throw Failure.unavailable }
    }
    public func protect(_ plaintext: Data) throws -> Data {
        try requireEnrollment()
        guard !plaintext.isEmpty, plaintext.count <= 16384 else { throw Failure.invalidRecord }
        try DeviceOperationAdmission.requireRecordAccess()
        let context = try biometricContext()
        defer { context.invalidate() }
        let key = try load(context)
        guard let publicKey = SecKeyCopyPublicKey(key),
              SecKeyIsAlgorithmSupported(publicKey, .encrypt, algorithm) else { throw Failure.unavailable }
        var record = prefix + plaintext
        defer { record.resetBytes(in: record.startIndex..<record.endIndex) }
        var error: Unmanaged<CFError>?
        guard let encrypted = SecKeyCreateEncryptedData(publicKey, algorithm, record as CFData, &error)
        else { throw Failure.unavailable }
        return Data("IMAS001\0".utf8) + (encrypted as Data)
    }
    /// Call off the main thread. Returned bytes must be cleared by the native caller.
    public func unprotect(_ envelope: Data) throws -> Data {
        try unprotectForAcknowledgement(envelope, authorize: {}, registerContext: { _ in })
    }
    // Module-only: the durable acknowledgement operation owns cancellation and
    // exact record checks, while this helper owns the biometric context.
    func unprotectForAcknowledgement(_ envelope: Data, authorize: () throws -> Void,
        registerContext: (LAContext) throws -> Void) throws -> Data {
        try requireEnrollment()
        let magic = Data("IMAS001\0".utf8)
        guard envelope.count > magic.count, envelope.count <= 18000,
              envelope.prefix(magic.count) == magic else { throw Failure.invalidRecord }
        try DeviceOperationAdmission.requireRecordAccess()
        try authorize()
        let context = try biometricContext()
        context.localizedReason = "Unlock your I-Mortal session on this device."
        defer { context.invalidate() }
        try registerContext(context)
        try authorize()
        let key = try load(context)
        try authorize()
        guard SecKeyIsAlgorithmSupported(key, .decrypt, algorithm) else { throw Failure.unavailable }
        var error: Unmanaged<CFError>?
        guard let decrypted = SecKeyCreateDecryptedData(key, algorithm,
            Data(envelope.dropFirst(magic.count)) as CFData, &error) else { throw Failure.unavailable }
        var record = decrypted as Data
        defer { record.resetBytes(in: record.startIndex..<record.endIndex) }
        try authorize()
        guard record.count > prefix.count, record.count <= prefix.count + 16384,
              record.prefix(prefix.count) == prefix else { throw Failure.invalidRecord }
        return Data(record.dropFirst(prefix.count))
    }
    private func biometricContext() throws -> LAContext {
        try requireEnrollment()
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        else { context.invalidate(); throw Failure.unavailable }
        return context
    }
    private func requireEnrollment() throws {
        guard enrollmentID.uuidString != "00000000-0000-0000-0000-000000000000" else {
            throw Failure.invalidRecord
        }
    }
    private func query(_ context: LAContext) -> [String: Any] {
        [kSecClass as String: kSecClassKey,
         kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
         kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
         kSecAttrApplicationTag as String: tag,
         kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrSynchronizable as String: false,
         kSecUseAuthenticationContext as String: context,
         kSecReturnRef as String: true]
    }
    private func load(_ context: LAContext) throws -> SecKey {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query(context) as CFDictionary, &result)
        guard status == errSecSuccess, let result else { throw Failure.security(status) }
        let key = result as! SecKey
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              attributes[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
              attributes[kSecAttrKeySizeInBits as String] as? Int == 256 else { throw Failure.unavailable }
        return key
    }
}
