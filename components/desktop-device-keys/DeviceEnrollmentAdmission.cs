namespace IMortal.DeviceKeys;

// No caller assertion, method name, configuration flag or TPM metadata authorizes
// enrollment. Replace this denial only through independently accepted native
// enrollment with fresh attestation, exact consent and one-use replay protection.
internal static class DeviceEnrollmentAdmission
{
    internal static void RequireAccepted() =>
        throw new InvalidOperationException("DEVICE_ENROLLMENT_ADMISSION_REQUIRED");
}
