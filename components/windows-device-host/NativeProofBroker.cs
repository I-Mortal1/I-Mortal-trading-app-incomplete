using System.Runtime.Versioning;
using System.Security.Cryptography;
using IMortal.NativeDeviceSession;
using IMortal.DeviceKeys;

namespace IMortal.WindowsDeviceHost;

// Installed by trusted native app composition after the real account service
// supplies a verified device session. No UI/QR/config hardware flags are accepted.
[SupportedOSPlatform("windows")]
public sealed class NativeProofBroker
{
    private readonly EnrollmentProofPolicy policy;
    public NativeProofBroker(DeviceSessionAuthority sessions,
        Func<VerifiedDeviceSession,CancellationToken,Task<bool>> confirmActiveSession)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(confirmActiveSession);
        policy=new(sessions);
    }
    // Legacy registration-key adapter is permanently retired. A separately
    // enrolled authentication role requires a versioned native protocol.
    public Task<byte[]> ProveAsync(byte[] message,CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        throw new InvalidOperationException("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED");
    }
}
