import Foundation
import LocalAuthentication
import Security
import CryptoKit

/// Retired signing-identity compatibility adapter, not an encryption-root issuer.
/// No enrollment or execution JIT can reactivate its creator or signing APIs.
public final class RegistrationDeviceKey {
    public enum Failure: Error { case invalidRegistration, existingKey, security(OSStatus), unsupportedAlgorithm, originalRegistrationSigningForbidden, legacySigningIdentityRetired }
    public struct PublicIdentity {
        public let keyTag: String
        public let publicKeyX963: Data
        public let algorithm = "ECDSA-P256-SHA256-P1363"
    }

    private let tag: Data
    private let validRegistration: Bool
    public init(registrationID: UUID) {
        validRegistration = registrationID.uuidString != "00000000-0000-0000-0000-000000000000"
        tag = Data("com.imortal.registration.identity.\(registrationID.uuidString)".utf8)
    }

    /// Compatibility entrypoint: legacy signing-identity creation is retired.
    public func createForAuthorizedRegistration() throws -> PublicIdentity {
        guard validRegistration else { throw Failure.invalidRegistration }
        // No enrollment or JIT acceptance can reactivate this legacy signing role.
        throw Failure.legacySigningIdentityRetired
    }

    /// Permanently forbidden for the original registration key, including
    /// possession and authentication. Execution JIT cannot enable this API.
    public func provePossession(canonicalChallenge: Data) throws -> Data {
        throw Failure.originalRegistrationSigningForbidden
    }

    func proveRecipientPossession(canonicalChallenge: Data, expectedFingerprint: String,
                                 context: LAContext, authorize: @escaping () throws -> Void) throws -> Data {
        throw Failure.originalRegistrationSigningForbidden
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

// Metadata from the locally loaded SecKey only; not an attestation result or a
// policy assertion accepted from a caller. Shared by registration/approval use.
enum HardwareSigningKeyPolicy {
    static func matches(_ attributes: [String: Any]?) -> Bool {
        guard let attributes else { return false }
        return attributes[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String &&
            attributes[kSecAttrKeySizeInBits as String] as? Int == 256
    }
}
