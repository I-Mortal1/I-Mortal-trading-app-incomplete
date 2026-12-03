// I_Mortal migration denial, shared by iOS/macOS; not a native JIT issuer.
enum TreasuryJitSigningGate {
    enum Denied: Error { case acceptanceRequired, deviceApprovalProfileRequired }
    static func requireAccepted() throws {
        throw Denied.acceptanceRequired
    }
    // Generic JIT cannot enable legacy single-key approval/possession signing.
    static func requireDeviceApprovalSigningProfile() throws {
        try requireAccepted()
        throw Denied.deviceApprovalProfileRequired
    }
}
