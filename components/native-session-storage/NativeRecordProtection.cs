using IMortal.DeviceKeys;
using System.Runtime.Versioning;

namespace IMortal.NativeSessionStorage;

// External applications cannot supply a software-key subclass. Software protection
// is available only to the friend test assembly, never as a production fallback.
public abstract class NativeRecordProtection
{
    internal NativeRecordProtection() { }
    internal abstract byte[] Protect(byte[] plaintext);
    internal abstract byte[] Unprotect(byte[] ciphertext);
}
[SupportedOSPlatform("windows")]
public sealed class WindowsNativeRecordProtection : NativeRecordProtection
{
    private readonly WindowsTpmSessionProtection key;
    public WindowsNativeRecordProtection(Guid registrationId) => key = new(registrationId);
    internal override byte[] Protect(byte[] plaintext) => key.Protect(plaintext);
    internal override byte[] Unprotect(byte[] ciphertext) => key.Unprotect(ciphertext);
}
[SupportedOSPlatform("linux")]
public sealed class LinuxNativeRecordProtection : NativeRecordProtection
{
    private readonly LinuxTpmSessionProtection key;
    private readonly string keyContext;
    private readonly Func<string> satisfiedPolicySession;
    public LinuxNativeRecordProtection(Guid registrationId, byte[] enrolledPublicArea,
        string keyContext, Func<string> satisfiedPolicySession)
    { key = new(registrationId, enrolledPublicArea); this.keyContext = keyContext; this.satisfiedPolicySession = satisfiedPolicySession; }
    internal override byte[] Protect(byte[] plaintext) => key.Protect(plaintext);
    internal override byte[] Unprotect(byte[] ciphertext)
    {
        // Deny before invoking a caller-supplied policy-session callback. The
        // device adapter independently denies direct calls at its own boundary.
        throw new InvalidOperationException("DEVICE_RECORD_ACCESS_ADMISSION_REQUIRED");
    }
}
