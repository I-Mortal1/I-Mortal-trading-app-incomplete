package com.imortal.auth
// I_Mortal migration denial; only independently accepted native JIT can replace it.
internal object TreasuryJitSigningGate {
    fun requireAccepted() {
        throw IllegalStateException("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED")
    }
    // Generic JIT acceptance never enables a legacy single approval signer.
    // An independently reviewed threshold/JIT/ZK bootstrap/consent profile is absent.
    fun requireDeviceApprovalSigningProfile() {
        requireAccepted()
        throw IllegalStateException("DEVICE_APPROVAL_SIGNING_PROFILE_REQUIRED")
    }
    // I_Mortal permanent legacy-authentication retirement, independent of JIT.
    fun requireRoleSeparatedAuthentication(): Nothing {
        throw IllegalStateException("ROLE_SEPARATED_DEVICE_AUTH_REQUIRED")
    }
}
