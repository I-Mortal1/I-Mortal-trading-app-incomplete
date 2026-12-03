using System.Formats.Asn1;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace IMortal.DeviceKeys;

/// <summary>
/// Retired signing-identity compatibility adapter, not an encryption-root issuer.
/// The public creator permanently denies; no TPM process helpers remain.
/// An independently admitted replacement host must provision
/// and authenticate the parent, encrypted authorization sessions and policy.
/// This adapter never creates an SRK, persistent TPM handle or owner authority.
/// The protected directory must be privately owned and free of symlink ancestors.
/// No TPM operation is performed by constructing this object.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxTpmRegistrationKey
{
    private readonly string directory;
    public LinuxTpmRegistrationKey(string privateStorageRoot, Guid registrationId)
    {
        if (registrationId == Guid.Empty) throw new ArgumentException("Registration identity required.");
        directory = Path.Combine(Path.GetFullPath(privateStorageRoot), registrationId.ToString("D"));
    }

    public Task<PublicDeviceIdentity> CreateForAuthorizedRegistrationAsync(
        string authenticatedParentContext, byte[] expectedParentName, string parentAuthorizationSession,
        string approvedSigningPolicyFile, CancellationToken cancellationToken = default)
    {
        // Permanent retirement, independent of enrollment/JIT and caller arguments.
        return Task.FromException<PublicDeviceIdentity>(new InvalidOperationException(
            "LEGACY_REGISTRATION_SIGNING_IDENTITY_RETIRED"));
    }

    // Permanent original-key prohibition; independent of execution JIT.
    // Separate nonexportable authentication keys must replace this legacy API.
    public Task<byte[]> ProvePossessionAsync(byte[] canonicalChallenge,
        string authenticatedParentContext, byte[] expectedParentName, string parentAuthorizationSession,
        string satisfiedSigningPolicySession, CancellationToken cancellationToken = default)
        => Task.FromException<byte[]>(new InvalidOperationException("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN"));

    public Task<byte[]> ProveBoundPossessionAsync(byte[] canonicalChallenge,
        string authenticatedParentContext, byte[] expectedParentName, string parentAuthorizationSession,
        string satisfiedSigningPolicySession, byte[] expectedSigningSpki, CancellationToken cancellationToken = default)
        => Task.FromException<byte[]>(new InvalidOperationException("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN"));

    public static byte[] NormalizeSignature(byte[] derSignature)
    {
        var reader = new AsnReader(derSignature, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        var output = new byte[64];
        for (var offset = 0; offset < 64; offset += 32)
        {
            var integer = sequence.ReadIntegerBytes().Span;
            if ((integer[0] & 128) != 0) throw new CryptographicException("Negative signature integer.");
            if (integer.Length > 1 && integer[0] == 0) integer = integer[1..];
            if (integer.Length > 32 || integer.ToArray().All(b => b == 0)) throw new CryptographicException("Invalid signature integer.");
            integer.CopyTo(output.AsSpan(offset + 32 - integer.Length));
        }
        sequence.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
        return output;
    }

}
