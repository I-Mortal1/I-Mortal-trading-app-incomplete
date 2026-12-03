namespace IMortal.NativeDeviceSession.Server.Scaling;

// I_Mortal: no administrative scaling authority is accepted yet.
// Email links, interface implementations and caller claims cannot admit effects.
// Replace this hold only through independently reviewed protected enrollment,
// hardware-backed MFA, exact dual-control consent and one-use authorization.
public static class AgentScalingAdministrativeAdmission
{
    public static void RequireAccepted() =>
        throw new InvalidOperationException("SCALING_ADMINISTRATIVE_ADMISSION_REQUIRED");
}
