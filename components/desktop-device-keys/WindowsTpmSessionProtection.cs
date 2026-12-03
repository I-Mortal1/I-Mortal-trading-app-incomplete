using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace IMortal.DeviceKeys;

/// <summary>Distinct, user-scoped TPM storage key. Never opens or exports a registration key.
/// Provision only after enrollment authorization. This is not hardware attestation or an unlock policy.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsTpmSessionProtection
{
    private static readonly CngProvider Provider = CngProvider.MicrosoftPlatformCryptoProvider;
    private readonly string name;
    private readonly byte[] context;
    public WindowsTpmSessionProtection(Guid registrationId)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (registrationId == Guid.Empty) throw new ArgumentException("Registration identity required.");
        name = $"I-Mortal.Session.Storage.{registrationId:D}";
        context = Encoding.ASCII.GetBytes(name);
    }
    public void CreateForAuthorizedEnrollment()
    {
        DeviceEnrollmentAdmission.RequireAccepted();
        if (CngKey.Exists(name, Provider)) throw new CryptographicException("Existing storage key must not be replaced.");
        using var key = CngKey.Create(CngAlgorithm.Rsa, name, new CngKeyCreationParameters
        {
            Provider = Provider, ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Decryption,
            Parameters = { new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None) }
        });
        try { Validate(key); } catch { key.Delete(); throw; }
    }
    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        DeviceRecordAccessAdmission.RequireAccepted();
        using var key = CngKey.Open(name, Provider); Validate(key);
        using var rsa = new RSACng(key);
        return SessionProtectionEnvelope.Protect(rsa, context, plaintext);
    }
    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
    {
        DeviceRecordAccessAdmission.RequireAccepted();
        using var key = CngKey.Open(name, Provider); Validate(key);
        using var rsa = new RSACng(key);
        return SessionProtectionEnvelope.Unprotect(rsa, context, ciphertext);
    }
    private static void Validate(CngKey key)
    {
        if (key.Provider != Provider || key.Algorithm != CngAlgorithm.Rsa || key.KeySize != 2048 ||
            key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Decryption || key.IsMachineKey)
            throw new CryptographicException("TPM storage key policy mismatch.");
    }
}

// Versioned bounded envelope: magic | RSA-OAEP-SHA256 wrapped AES key (256) |
// nonce (12) | tag (16) | ciphertext. Identity and header are authenticated.
// No production software key fallback. Caller must wipe returned plaintext after use.
internal static class SessionProtectionEnvelope
{
    private static readonly byte[] Magic = "IMSS001\0"u8.ToArray();
    private const int Header = 8 + 256 + 12 + 16;
    private const int Maximum = 16384;
    internal static byte[] Protect(RSA rsa, ReadOnlySpan<byte> context, ReadOnlySpan<byte> plaintext)
    {
        if (rsa.KeySize != 2048 || plaintext.Length is < 1 or > Maximum || context.Length is < 1 or > 256)
            throw new CryptographicException("Invalid storage envelope.");
        var secret = RandomNumberGenerator.GetBytes(32);
        try
        {
            var wrapped = rsa.Encrypt(secret, RSAEncryptionPadding.OaepSHA256);
            if (wrapped.Length != 256) throw new CryptographicException();
            var output = new byte[Header + plaintext.Length]; Magic.CopyTo(output, 0); wrapped.CopyTo(output, 8);
            RandomNumberGenerator.Fill(output.AsSpan(264, 12));
            var aad = context.ToArray().Concat(output.AsSpan(0, 276).ToArray()).ToArray();
            using var aes = new AesGcm(secret, 16);
            aes.Encrypt(output.AsSpan(264, 12), plaintext, output.AsSpan(Header), output.AsSpan(276, 16), aad);
            return output;
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }
    internal static byte[] Unprotect(RSA rsa, ReadOnlySpan<byte> context, ReadOnlySpan<byte> envelope)
        => UnprotectWithWrappedKey(context, envelope,
            wrapped => rsa.KeySize == 2048 ? rsa.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256) : throw new CryptographicException());

    internal static byte[] UnprotectWithWrappedKey(ReadOnlySpan<byte> context, ReadOnlySpan<byte> envelope,
        Func<byte[], byte[]> unwrap)
    {
        if (envelope.Length <= Header || envelope.Length > Header + Maximum ||
            context.Length is < 1 or > 256 || !envelope[..8].SequenceEqual(Magic))
            throw new CryptographicException("Invalid storage envelope.");
        // Native unwrap can prompt or block. Retain one ciphertext snapshot for
        // validation, authenticated header and decryption across that boundary.
        var exactEnvelope = envelope.ToArray();
        envelope = exactEnvelope;
        var exactContext = context.ToArray();
        context = exactContext;
        var plaintext = new byte[envelope.Length - Header]; byte[]? secret = null;
        try
        {
            secret = unwrap(envelope.Slice(8, 256).ToArray());
            if (secret.Length != 32) throw new CryptographicException();
            var aad = context.ToArray().Concat(envelope[..276].ToArray()).ToArray();
            using var aes = new AesGcm(secret, 16);
            aes.Decrypt(envelope.Slice(264, 12), envelope[Header..], envelope.Slice(276, 16), plaintext, aad);
            return plaintext;
        }
        catch { CryptographicOperations.ZeroMemory(plaintext); throw new CryptographicException("Storage envelope unavailable."); }
        finally { if (secret is not null) CryptographicOperations.ZeroMemory(secret); }
    }
}
