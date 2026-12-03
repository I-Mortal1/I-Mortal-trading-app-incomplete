using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace IMortal.DeviceKeys;

/// <summary>TPM key agreement root for one registration. Only the public key
/// leaves this boundary. The protected verifier must check native attestation.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsTpmRegistrationEncryptionRoot
{
    private static readonly CngProvider Provider = CngProvider.MicrosoftPlatformCryptoProvider;
    private static readonly CngAlgorithm Algorithm = CngAlgorithm.ECDiffieHellmanP256;
    private readonly string keyName;

    internal WindowsTpmRegistrationEncryptionRoot(Guid registrationId)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (registrationId == Guid.Empty) throw new ArgumentException("Registration identity required.");
        keyName = $"I-Mortal.Registration.EncryptionRoot.v1.{registrationId:D}";
    }

    internal byte[] ProvisionForAuthorizedEnrollment()
    {
        DeviceEnrollmentAdmission.RequireAccepted();
        if (CngKey.Exists(keyName, Provider))
            throw new InvalidOperationException("REGISTRATION_ENCRYPTION_ROOT_READBACK_REQUIRED");

        using var key = CngKey.Create(Algorithm, keyName, new CngKeyCreationParameters
        {
            Provider = Provider,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.KeyAgreement,
            KeyCreationOptions = CngKeyCreationOptions.None
        });
        return ReadPublicKey(key);
    }

    internal byte[] ReadBackForAuthorizedEnrollment()
    {
        DeviceEnrollmentAdmission.RequireAccepted();
        using var key = CngKey.Open(keyName, Provider);
        return ReadPublicKey(key);
    }

    private static byte[] ReadPublicKey(CngKey key)
    {
        if (key.Provider != Provider || key.Algorithm != Algorithm || key.KeySize != 256 ||
            key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.KeyAgreement ||
            key.IsMachineKey || key.IsEphemeral)
            throw new CryptographicException("REGISTRATION_ENCRYPTION_ROOT_POLICY_MISMATCH");

        using var agreement = new ECDiffieHellmanCng(key);
        return agreement.ExportSubjectPublicKeyInfo();
    }
}
