import Foundation
import LocalAuthentication
import Security
import CryptoKit

/// Independent hardware key for trading consent and trading-device proofs only.
/// Enroll its public identity separately; it must differ from the registration key.
/// No login, wallet-owner signature or private-key export is exposed.
public final class TransactionApprovalKey {
    public enum Failure: Error { case invalidEnrollment, existingKey, security(OSStatus), unsupportedAlgorithm }
    public struct PublicIdentity {
        public let keyTag: String
        public let publicKeyX963: Data
        public let algorithm = "ECDSA-P256-SHA256-P1363"
    }

    private let tag: Data
    private let validApproval: Bool
    public init(approvalID: UUID) {
        validApproval = approvalID.uuidString != "00000000-0000-0000-0000-000000000000"
        tag = Data("com.imortal.trading.approval.\(approvalID.uuidString)".utf8)
    }

    /// Call on the registering iPhone, never on the account server. The private
    /// key is generated inside Secure Enclave and is not returned or exported.
    public func createForAuthorizedEnrollment() throws -> PublicIdentity {
        guard validApproval else { throw Failure.invalidEnrollment }
        try DeviceOperationAdmission.requireEnrollment()
        var existing: CFTypeRef?
        let found = SecItemCopyMatching(query() as CFDictionary, &existing)
        guard found == errSecItemNotFound else {
            if found == errSecSuccess { throw Failure.existingKey }
            throw Failure.security(found)
        }
        // Keychain insertion reserves this identity atomically across processes.
        // A failed/uncertain attempt requires explicit recovery, never auto-reset.
        let reservation: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.imortal.trading.approval.enrollment",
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
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &error) else {
            throw Failure.security(errSecParam)
        }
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
            if let error { throw error.takeRetainedValue() as Error }
            throw Failure.security(errSecNotAvailable)
        }
        guard HardwareSigningKeyPolicy.matches(SecKeyCopyAttributes(key) as? [String: Any]),
              SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256) else {
            throw Failure.unsupportedAlgorithm
        }
        guard let publicKey = SecKeyCopyPublicKey(key),
              let bytes = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw Failure.security(errSecDecode)
        }
        // Leave uncertain enrollment reserved for explicit recovery.
        return PublicIdentity(keyTag: String(decoding: tag, as: UTF8.self), publicKeyX963: bytes)
    }

    /// Sign the server's exact canonical challenge bytes using fresh biometric
    /// authorization. The server must independently verify nonce/account/device,
    /// expiry, single-use consumption and hardware enrollment provenance.
    public func provePossession(canonicalChallenge: Data) throws -> Data {
        try TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        guard validApproval else { throw Failure.invalidEnrollment }
        guard !canonicalChallenge.isEmpty, canonicalChallenge.count <= 16384 else {
            throw Failure.invalidEnrollment
        }
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var biometricError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &biometricError),
              context.biometryType == .faceID else { throw Failure.security(errSecAuthFailed) }
        context.localizedReason = "Verify this independent I_Mortal trading approval key."
        defer { context.invalidate() }
        return try signChallenge(canonicalChallenge, context: context)
    }

    /// Fresh Face ID proof for ONE native-reviewed chat transaction. This signs
    /// an authentication challenge, never a blockchain transaction or owner key export.
    public func approveTransaction(canonicalChallenge: Data, displaySummary: String) throws -> Data {
        try TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        guard validApproval else { throw Failure.invalidEnrollment }
        guard !canonicalChallenge.isEmpty, canonicalChallenge.count <= 16384,
              !displaySummary.isEmpty, displaySummary.count <= 4000 else { throw Failure.invalidEnrollment }
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
              context.biometryType == .faceID else { throw Failure.security(errSecAuthFailed) }
        context.localizedReason = "Approve this I_Mortal transaction: " + String(displaySummary.prefix(500))
        return try signChallenge(canonicalChallenge, context: context)
    }

    private func signChallenge(_ canonicalChallenge: Data, context: LAContext) throws -> Data {
        try TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        guard validApproval, !canonicalChallenge.isEmpty, canonicalChallenge.count <= 16384 else {
            throw Failure.invalidEnrollment
        }
        var attributes = query()
        attributes[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        guard status == errSecSuccess, let result else { throw Failure.security(status) }
        let key = result as! SecKey
        guard HardwareSigningKeyPolicy.matches(SecKeyCopyAttributes(key) as? [String: Any]),
              SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256) else {
            throw Failure.unsupportedAlgorithm
        }
        var error: Unmanaged<CFError>?
        // Keychain lookup and biometric interaction can outlive earlier checks.
        // Native admission must still bind the exact hardware operation/deadline.
        try TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256,
            canonicalChallenge as CFData, &error) else {
            if let error { throw error.takeRetainedValue() as Error }
            throw Failure.security(errSecAuthFailed)
        }
        try TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        let proof = try P256.Signing.ECDSASignature(derRepresentation: signature as Data).rawRepresentation
        try TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        return proof
    }

    private func query() -> [String: Any] {
        [kSecClass as String: kSecClassKey,
         kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
         kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
         kSecAttrApplicationTag as String: tag,
         kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
         kSecUseDataProtectionKeychain as String: true,
         kSecReturnRef as String: true]
    }
}
