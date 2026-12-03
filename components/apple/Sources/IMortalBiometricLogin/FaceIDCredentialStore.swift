import Foundation
import LocalAuthentication
import Security

/// Stores an account refresh credential, not the password or biometric data.
/// The caller must exchange the retrieved credential with the server and persist
/// the rotated credential before treating the app session as authenticated.
public final class FaceIDCredentialStore {
    public enum Failure: Error {
        case faceIDUnavailable
        case keychain(OSStatus)
        case invalidCredential
    }

    private let service: String
    public init(service: String = "com.imortal.account.refresh") {
        self.service = service
    }

    private func faceIDContext() throws -> LAContext {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
              context.biometryType == .faceID else {
            context.invalidate()
            throw Failure.faceIDUnavailable
        }
        return context
    }

    /// Invoke only after verified email/password login and explicit opt-in.
    /// Also invoke after every successful server-side refresh rotation.
    public func save(_ credential: Data, accountID: String) throws {
        try DeviceOperationAdmission.requireRecordAccess()
        guard !credential.isEmpty, !accountID.isEmpty else { throw Failure.invalidCredential }
        let context = try faceIDContext()
        defer { context.invalidate() }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, &error) else {
            throw Failure.keychain(errSecParam)
        }
        var item = query(accountID)
        item[kSecAttrAccessControl as String] = access
        item[kSecValueData as String] = credential
        // Replace rather than downgrade an existing item's access control.
        let deleted = SecItemDelete(query(accountID) as CFDictionary)
        guard deleted == errSecSuccess || deleted == errSecItemNotFound else {
            throw Failure.keychain(deleted)
        }
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure.keychain(status) }
    }

    /// Blocking Keychain API: call off the main thread while the app is active.
    /// Cancellation, lockout, changed enrollment and denied permission throw.
    public func unlock(accountID: String) throws -> Data {
        try DeviceOperationAdmission.requireRecordAccess()
        guard !accountID.isEmpty else { throw Failure.invalidCredential }
        let context = try faceIDContext()
        defer { context.invalidate() }
        context.localizedReason = "Use Face ID to sign in to I-Mortal."
        var item = query(accountID)
        item[kSecUseAuthenticationContext as String] = context
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &result)
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        guard let data = result as? Data, !data.isEmpty else { throw Failure.invalidCredential }
        return data
    }

    /// On sign-out, revoke the server refresh family and delete the local item.
    public func remove(accountID: String) throws {
        guard !accountID.isEmpty else { throw Failure.invalidCredential }
        let status = SecItemDelete(query(accountID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Failure.keychain(status)
        }
    }

    private func query(_ accountID: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: accountID,
         kSecAttrSynchronizable as String: false,
         kSecUseDataProtectionKeychain as String: true]
    }
}
