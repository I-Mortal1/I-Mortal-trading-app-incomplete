namespace IMortal.NativeDeviceSession;
// I_Mortal migration denial; not independent native JIT issuance/acceptance.
public static class NativeSessionJitGate
{
    public static void RequireAccepted() =>
        throw new InvalidOperationException("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED");
    // I_Mortal v1 wallet-owner authentication is permanently retired. Accepting
    // JIT later must not authorize this legacy proof/issuer. A distinct v2
    // composition must establish role-separated identity and current authority.
    public static void RequireRoleSeparatedAuthentication() =>
        throw new InvalidOperationException("ROLE_SEPARATED_DEVICE_AUTH_REQUIRED");
}
