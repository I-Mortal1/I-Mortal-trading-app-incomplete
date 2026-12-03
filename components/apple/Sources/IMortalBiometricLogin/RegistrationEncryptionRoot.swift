import Foundation
import Security

/// Candidate Secure Enclave key agreement root for one registration.
final class RegistrationEncryptionRoot {
    enum Failure: Error {
        case invalidRegistration, readbackRequired, keychainUnavailable
        case unsupportedKeyPolicy, publicKeyUnavailable
    }

    private let tag: Data

    init(registrationID: UUID) throws {
        guard registrationID.uuidString != "00000000-0000-0000-0000-000000000000" else {
            throw Failure.invalidRegistration
        }
        tag = Data("com.imortal.registration.encryption-root.v1.\(registrationID.uuidString)".utf8)
    }

    func provisionForAuthorizedEnrollment() throws -> Data {
        try DeviceOperationAdmission.requireEnrollment()
        var existing: CFTypeRef?
        let status = SecItemCopyMatching(query() as CFDictionary, &existing)
        if status == errSecSuccess { throw Failure.readbackRequired }
        guard status == errSecItemNotFound else { throw Failure.keychainUnavailable }

        let reservation: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.imortal.registration.encryption-root.enrollment.v1",
            kSecAttrAccount as String: String(decoding: tag, as: UTF8.self),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
            kSecValueData as String: tag
        ]
        let reserved = SecItemAdd(reservation as CFDictionary, nil)
        if reserved == errSecDuplicateItem { throw Failure.readbackRequired }
        guard reserved == errSecSuccess else { throw Failure.keychainUnavailable }

        // Preserve the reservation on an uncertain outcome for explicit readback.
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil
        ) else { throw Failure.keychainUnavailable }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access,
                kSecAttrCanSign as String: false,
                kSecAttrCanDerive as String: true
            ]
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else {
            throw Failure.keychainUnavailable
        }
        return try publicKey(for: key)
    }

    func readBackForAuthorizedEnrollment() throws -> Data {
        try DeviceOperationAdmission.requireEnrollment()
        var key: CFTypeRef?
        guard SecItemCopyMatching(query() as CFDictionary, &key) == errSecSuccess,
              let key, CFGetTypeID(key) == SecKeyGetTypeID() else {
            throw Failure.keychainUnavailable
        }
        // The Core Foundation type has been checked before using the key.
        return try publicKey(for: key as! SecKey)
    }

    private func query() -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: tag,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnRef as String: true
        ]
    }

    private func publicKey(for key: SecKey) throws -> Data {
        guard let metadata = SecKeyCopyAttributes(key) as? [String: Any],
              metadata[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
              metadata[kSecAttrKeySizeInBits as String] as? Int == 256,
              metadata[kSecAttrCanSign as String] as? Bool == false,
              SecKeyIsAlgorithmSupported(key, .keyExchange, .ecdhKeyExchangeStandard) else {
            throw Failure.unsupportedKeyPolicy
        }
        guard let publicKey = SecKeyCopyPublicKey(key),
              let bytes = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
              bytes.count == 65, bytes.first == 0x04 else {
            throw Failure.publicKeyUnavailable
        }
        return bytes
    }
}
