namespace IMortal.DeviceKeys;

// Enrollment metadata alone never authorizes an encryption/decryption event.
// No accepted current, device-bound, scope-bound native operation issuer exists.
internal static class DeviceRecordAccessAdmission
{
    internal static void RequireAccepted() =>
        throw new InvalidOperationException("DEVICE_RECORD_ACCESS_ADMISSION_REQUIRED");
}
