using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace IMortal.DeviceKeys;

public sealed record PublicDeviceIdentity(string KeyReference, byte[] PublicKeySpki,
    string SignatureAlgorithm = "ECDSA-P256-SHA256-P1363", string PublicKeyAlgorithm = "EC-P256");

/// <summary>Retired signing-identity compatibility adapter; its creator always denies.
/// Original registration keys never sign; possession uses a separate enrolled
/// authentication key. Public metadata does not replace TPM attestation.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsTpmRegistrationKey(Guid registrationId)
{
    private readonly string name = registrationId != Guid.Empty
        ? $"I-Mortal.Registration.Identity.{registrationId:D}"
        : throw new ArgumentException("Registration identity required.");
    private static readonly CngProvider Provider = CngProvider.MicrosoftPlatformCryptoProvider;

    public PublicDeviceIdentity CreateForAuthorizedRegistration()
    {
        // Permanently retired signing-identity template; enrollment cannot enable it.
        throw new InvalidOperationException("LEGACY_REGISTRATION_SIGNING_IDENTITY_RETIRED");
    }

    public PublicDeviceIdentity GetPublicIdentity()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var key=CngKey.Open(name,Provider);
        Validate(key);
        using var signer=new ECDsaCng(key);
        return new PublicDeviceIdentity(name,signer.ExportSubjectPublicKeyInfo());
    }

    public byte[] ProvePossession(ReadOnlySpan<byte> canonicalChallenge)
    {
        // Permanent original-key prohibition, independent of execution JIT.
        // Authentication must enroll a separate nonexportable key.
        throw new InvalidOperationException("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN");
    }

    private static void Validate(CngKey key)
    {
        if (!PolicyMatches(key.Provider, key.Algorithm, key.ExportPolicy,
                key.KeySize, key.KeyUsage, key.IsMachineKey))
            throw new CryptographicException("TPM key policy mismatch.");
    }

    // Predicate over locally queried CNG metadata. This is not hardware
    // attestation and no caller-supplied metadata authorizes key use.
    private static bool PolicyMatches(CngProvider? provider, CngAlgorithm? algorithm,
        CngExportPolicies exportPolicy, int size, CngKeyUsages usage, bool machineKey) =>
        provider == Provider && algorithm == CngAlgorithm.ECDsaP256 &&
        exportPolicy == CngExportPolicies.None && size == 256 &&
        usage == CngKeyUsages.Signing && !machineKey;
}
