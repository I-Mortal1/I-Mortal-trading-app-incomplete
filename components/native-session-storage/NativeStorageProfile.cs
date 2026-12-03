using IMortal.NativeDeviceSession;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IMortal.NativeSessionStorage;

/// <summary>Immutable enrollment inputs, supplied only by the trusted native host.
/// A callback is not itself attestation: production must compose the real verifier.</summary>
public sealed class NativeStorageProfile
{
    private readonly byte[] issuer;
    private readonly string audience, account, device;
    private readonly Func<bool> currentContext;
    private readonly byte[] digest;
    internal byte[] Digest => digest.ToArray();
    public NativeStorageProfile(byte[] pinnedIssuerSpki, string audience, string accountRef,
        string deviceRef, Func<bool> currentProtectedContext)
    {
        if (!Uri.TryCreate(audience, UriKind.Absolute, out var uri) || uri.Scheme != "https" ||
            uri.UserInfo.Length != 0 || uri.GetLeftPart(UriPartial.Authority) != audience ||
            !Hex(accountRef) || !Hex(deviceRef) || currentProtectedContext is null) throw new CryptographicException("Invalid native storage profile.");
        if (pinnedIssuerSpki is null || pinnedIssuerSpki.Length is < 1 or > 256) throw new CryptographicException("Invalid issuer key.");
        issuer = pinnedIssuerSpki.ToArray();
        using var key = ECDsa.Create(); key.ImportSubjectPublicKeyInfo(issuer, out var count);
        if (count != issuer.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            !key.ExportSubjectPublicKeyInfo().SequenceEqual(issuer)) throw new CryptographicException("Invalid issuer key.");
        this.audience = audience; account = accountRef; device = deviceRef; currentContext = currentProtectedContext;
        digest = SHA256.HashData(Encoding.UTF8.GetBytes("I-MORTAL:NATIVE-STORAGE:V1\n" + audience + "\n" + account + "\n" + device + "\n" + Convert.ToHexStringLower(SHA256.HashData(issuer))));
    }
    internal void Check() { if (!currentContext()) throw new CryptographicException("Current protected native context required."); }
    internal NativeSessionActivation ReplacementActivation(IReadOnlyDictionary<string,string> subject,
        NativeSessionDeliveryReceipt receipt, string commit, long revision, TimeProvider clock) =>
        new(issuer, audience, subject, receipt, commit, revision, currentContext, clock);
    internal static bool Hex(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    // Independent signature/binding verification at the storage commit boundary.
    // Live nonce/channel checks in NativeSessionActivation are still mandatory.
    internal void Verify(NativeStoredRecord record, long now, bool atPromotion)
    {
        if (record.Payload.Length is < 1 or > 4096 || record.Signature.Length != 64) throw new CryptographicException();
        var message = Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(record.Payload).ToArray();
        using var key = ECDsa.Create(); key.ImportSubjectPublicKeyInfo(issuer, out _);
        if (!key.VerifyData(message, record.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) ||
            record.Activation != Convert.ToHexStringLower(SHA256.HashData(message.Concat(record.Signature).ToArray()))) throw new CryptographicException();
        using var doc = JsonDocument.Parse(record.Payload);
        var p = doc.RootElement;
        Exact(p, ["protocol", "audience", "subject", "request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest",
            "session_revision", "native_nonce", "issued_at", "expires_at", "signer_fingerprint", "scope"]);
        var subject = p.GetProperty("subject"); Exact(subject, ["account_ref", "device_ref", "session_ref", "grant_ref"]);
        foreach (var value in subject.EnumerateObject()) if (!Hex(value.Value.GetString())) throw new CryptographicException();
        var issued = p.GetProperty("issued_at").GetInt64(); var expires = p.GetProperty("expires_at").GetInt64();
        if (p.GetProperty("protocol").GetString() != "imortal-native-session-activation-v1" ||
            p.GetProperty("scope").GetString() != "account-session-only" || p.GetProperty("audience").GetString() != audience ||
            subject.GetProperty("account_ref").GetString() != account || subject.GetProperty("device_ref").GetString() != device ||
            p.GetProperty("request_digest").GetString() != record.Request || p.GetProperty("envelope_digest").GetString() != record.Envelope ||
            p.GetProperty("signer_fingerprint").GetString() != Convert.ToHexStringLower(SHA256.HashData(issuer)) ||
            !Hex(p.GetProperty("delivery_commit_digest").GetString()) || !Hex(p.GetProperty("session_commit_digest").GetString()) ||
            !Hex(p.GetProperty("native_nonce").GetString()) || p.GetProperty("session_revision").GetInt64() < 1 ||
            now < 0 || issued < record.Created || issued > now || expires <= issued || expires - issued > 30 ||
            (atPromotion && now >= expires)) throw new CryptographicException();
    }
    private static void Exact(JsonElement element, string[] names)
    {
        var remaining = new HashSet<string>(names, StringComparer.Ordinal);
        foreach (var item in element.EnumerateObject()) if (!remaining.Remove(item.Name)) throw new CryptographicException();
        if (remaining.Count != 0) throw new CryptographicException();
    }
}
