using System.Runtime.Versioning;
using System.Security.Cryptography;
using IMortal.DeviceKeys;
using IMortal.NativeDeviceSession;

namespace IMortal.WindowsDeviceHost;

[SupportedOSPlatform("windows")]
public static class WindowsSessionRequestSigner
{
    // Retired v1 registration-key proof adapter. No key access or signing occurs.
    // A pinned request alone does not establish an independent authentication role.
    public static Task<byte[]> SignAsync(VerifiedDeviceSessionRequest request,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        throw new InvalidOperationException("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED");
    }
}
