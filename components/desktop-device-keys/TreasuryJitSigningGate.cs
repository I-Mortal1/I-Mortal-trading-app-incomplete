namespace IMortal.DeviceKeys;
// I_Mortal migration denial; not a native JIT issuer or acceptance flag.
internal static class TreasuryJitSigningGate
{
    internal static void RequireAccepted() =>
        throw new InvalidOperationException("TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED");
}
