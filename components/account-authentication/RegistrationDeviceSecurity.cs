namespace IMortal.AccountAuthentication;

/// <summary>
/// Server-provisioned enrollment boundary; never supplied by request JSON.
/// A real implementation must authorize this registration's originating device,
/// provision independent hardware-backed non-exportable keys, validate fresh
/// possession/attestation and retain an authenticated account/device binding.
/// The original device encryption root never signs, authenticates a challenge,
/// leaves the device or derives execution/threshold shares. Possession proofs
/// must use a separately enrolled authentication-role key. A root fingerprint
/// is public binding metadata only, never enrollment or signing authority.
/// Merely accepting a device ID or client hardware flags does not satisfy it.
/// No operational implementation is supplied by the current broker providers.
/// </summary>
public interface IRegistrationDeviceSecurity
{
    Task RequireEnrollmentAsync(CancellationToken cancellationToken);
}

public sealed class DeviceEnrollmentUnavailableException : InvalidOperationException
{
    public DeviceEnrollmentUnavailableException()
        : base("Registration requires authorized hardware-backed device enrollment, which is not configured.") { }
}

/// <summary>
/// Current fail-closed composition. The original provisioning contract disables
/// key creation and encryption execution, and provider enrollment methods deny.
/// There is deliberately no software key, fingerprint or password-derived fallback.
/// </summary>
public sealed class UnavailableRegistrationDeviceSecurity : IRegistrationDeviceSecurity
{
    public Task RequireEnrollmentAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        throw new DeviceEnrollmentUnavailableException();
    }
}
