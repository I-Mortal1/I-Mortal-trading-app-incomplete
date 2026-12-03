import Foundation
import CryptoKit

/// Trusted native configuration only. The callback must compose real current
/// attestation/channel checks; supplying a closure is not proof of attestation.
public final class NativeSessionStoreProfile: CustomStringConvertible, CustomDebugStringConvertible {
    let origin: String
    let account: String
    let device: String
    let enrollmentID: UUID
    let issuer: Data
    let issuerFingerprint: String
    let digest: String
    private let currentContext: () -> Bool
    public init(origin: String, accountRef: String, deviceRef: String, enrollmentID: UUID,
        pinnedIssuerSPKI: Data, currentProtectedContext: @escaping () -> Bool) throws {
        guard let url = URLComponents(string: origin), url.scheme == "https", let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.path.isEmpty, url.query == nil, url.fragment == nil,
              origin.utf8.allSatisfy({ $0 > 32 && $0 < 127 && $0 != 34 && $0 != 92 }),
              Self.hex(accountRef), Self.hex(deviceRef), enrollmentID.uuidString != "00000000-0000-0000-0000-000000000000",
              pinnedIssuerSPKI.count == 91 else { throw DurableNativeSessionStore.Failure.unavailable }
        let key = try P256.Signing.PublicKey(derRepresentation: pinnedIssuerSPKI)
        guard key.derRepresentation == pinnedIssuerSPKI else { throw DurableNativeSessionStore.Failure.unavailable }
        self.origin = origin; account = accountRef; device = deviceRef; self.enrollmentID = enrollmentID
        let publicBytes = Data(pinnedIssuerSPKI), fingerprint = NativeSessionEnvelope.digest(pinnedIssuerSPKI)
        issuer = publicBytes; issuerFingerprint = fingerprint
        digest = NativeSessionEnvelope.digest(Data("I-MORTAL:APPLE-SESSION-STORE:V1\n\(origin)\n\(accountRef)\n\(deviceRef)\n\(enrollmentID.uuidString)\n\(fingerprint)".utf8))
        currentContext = currentProtectedContext
    }
    func check() throws { guard currentContext() else { throw DurableNativeSessionStore.Failure.unavailable } }
    static func hex(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    func subject(_ value: [String: String]) throws -> [String: String] {
        guard Set(value.keys) == ["account_ref", "device_ref", "grant_ref", "session_ref"],
              value.values.allSatisfy(Self.hex), value["account_ref"] == account, value["device_ref"] == device else {
            throw DurableNativeSessionStore.Failure.unavailable
        }
        return value
    }
    public var description: String { "NativeSessionStoreProfile [redacted]" }
    public var debugDescription: String { description }
}
