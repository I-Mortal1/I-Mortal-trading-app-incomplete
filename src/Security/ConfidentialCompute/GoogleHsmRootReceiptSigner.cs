using System.Net.Http;
using System.Net.Http.Headers;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.TrustBroker.Security.ConfidentialCompute;

/// <summary>Protected deployment dependency, never a browser token or request flag.</summary>
public interface IGoogleHsmRootAuthorization
{
    // Authenticate durable original commit, exact canonical receipt AND signing
    // digest, current role/key enrollment, workload, policy, grant and expiry.
    bool IsCurrent(AuthorizationCommit committed, string keyVersion, string publicKeyFingerprint,
        string receiptSha256, string signingDigestSha256);
    string GetShortLivedWorkloadAccessToken();
}

/// <summary>
/// Sign-only P-256 Google HSM adapter for the existing root publisher interface.
/// Explicit v2 signature domain; semantic v1 receipt scope stays unchanged.
/// No key creation/import/export, implicit credentials, retry or Ed25519 fallback.
/// Enrollment and workload identity remain independent production dependencies.
/// </summary>
public sealed class GoogleHsmRootReceiptSigner : IProtectedRootReceiptSigner, IDisposable
{
    private static readonly Regex Resource = new(@"\Aprojects/[a-z][a-z0-9-]{4,61}[a-z0-9]/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}/cryptoKeyVersions/[1-9][0-9]*\z", RegexOptions.CultureInvariant);
    private static readonly Regex Token = new(@"\A[A-Za-z0-9._~+/-]{16,8192}={0,2}\z", RegexOptions.CultureInvariant);
    private static readonly BigInteger Order = new(Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"), true, true);
    private readonly string _version, _fingerprint;
    private readonly ECDsa _publicKey;
    private readonly IGoogleHsmRootAuthorization _authority;
    private readonly HttpClient _http;
    private readonly object _lock = new();

    public GoogleHsmRootReceiptSigner(string keyVersion, byte[] enrolledPublicKeySpki,
        IGoogleHsmRootAuthorization authority)
        : this(keyVersion,enrolledPublicKeySpki,authority,new HttpClientHandler { AllowAutoRedirect=false, UseProxy=false }) { }

    // Private seam used by local fake-provider tests; never an app configuration.
    private GoogleHsmRootReceiptSigner(string keyVersion, byte[] enrolledPublicKeySpki,
        IGoogleHsmRootAuthorization authority, HttpMessageHandler handler)
    {
        if (!Resource.IsMatch(keyVersion ?? "")) throw new ArgumentException("GOOGLE_HSM_KEY_VERSION_REQUIRED");
        _authority=authority ?? throw new ArgumentNullException(nameof(authority));
        _publicKey=ECDsa.Create();
        try {
            _publicKey.ImportSubjectPublicKeyInfo(enrolledPublicKeySpki, out var consumed);
            var p=_publicKey.ExportParameters(false);
            if (consumed!=enrolledPublicKeySpki.Length || p.Curve.Oid.Value!="1.2.840.10045.3.1.7" ||
                !_publicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(enrolledPublicKeySpki))
                throw new ArgumentException("PINNED_P256_SPKI_REQUIRED");
        } catch { _publicKey.Dispose(); throw; }
        _version=keyVersion!;_fingerprint=Convert.ToHexStringLower(SHA256.HashData(enrolledPublicKeySpki));
        _http=new HttpClient(handler) { Timeout=TimeSpan.FromSeconds(10) };
    }

    public byte[] SignRootReceipt(AuthorizationCommit committed, ReadOnlyMemory<byte> canonicalReceipt)
    {
        lock (_lock) {
            try {
                var receipt=canonicalReceipt.ToArray(); ValidateReceipt(receipt);
                var receiptHash=Convert.ToHexStringLower(SHA256.HashData(receipt));
                var domain=new SortedDictionary<string,object>(StringComparer.Ordinal) {
                    ["algorithm"]="EC_SIGN_P256_SHA256", ["key_fingerprint"]=_fingerprint,
                    ["key_version"]=_version, ["payload_sha256"]=receiptHash,
                    ["protocol"]="imortal-protected-signature-v2", ["role"]="root-receipt"
                };
                var hash=SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(domain));
                var hashHex=Convert.ToHexStringLower(hash);
                bool Current() => _authority.IsCurrent(committed,_version,_fingerprint,receiptHash,hashHex);
                if (committed is null || !Current()) throw new InvalidOperationException();
                using var metadata=Exchange(false,null);
                var m=metadata.RootElement;
                if (m.GetProperty("name").GetString()!=_version || m.GetProperty("state").GetString()!="ENABLED" ||
                    m.GetProperty("protectionLevel").GetString()!="HSM" || m.GetProperty("algorithm").GetString()!="EC_SIGN_P256_SHA256" ||
                    m.TryGetProperty("importJob",out _) || m.TryGetProperty("importTime",out _)) throw new InvalidOperationException();
                // Recheck after remote metadata latency, before HSM signing.
                if (!Current()) throw new InvalidOperationException();
                var body=JsonSerializer.SerializeToUtf8Bytes(new { digest=new { sha256=Convert.ToBase64String(hash) }, digestCrc32c=Crc32C(hash).ToString(System.Globalization.CultureInfo.InvariantCulture) });
                using var response=Exchange(true,body);var r=response.RootElement;
                if (r.GetProperty("name").GetString()!=_version || r.GetProperty("protectionLevel").GetString()!="HSM" ||
                    r.GetProperty("verifiedDigestCrc32c").ValueKind!=JsonValueKind.True) throw new InvalidOperationException();
                var encoded=r.GetProperty("signature").GetString();
                if (encoded is null || encoded.Length>144) throw new InvalidOperationException();
                var der=Convert.FromBase64String(encoded);
                if (r.GetProperty("signatureCrc32c").GetString()!=Crc32C(der).ToString(System.Globalization.CultureInfo.InvariantCulture) ||
                    !_publicKey.VerifyHash(hash,der,DSASignatureFormat.Rfc3279DerSequence)) throw new InvalidOperationException();
                var reader=new System.Formats.Asn1.AsnReader(der,System.Formats.Asn1.AsnEncodingRules.DER);
                var sequence=reader.ReadSequence();var x=sequence.ReadInteger();var y=sequence.ReadInteger();
                sequence.ThrowIfNotEmpty();reader.ThrowIfNotEmpty();
                if (x<=0 || x>=Order || y<=0 || y>=Order) throw new InvalidOperationException();
                y=BigInteger.Min(y,Order-y);var raw=new byte[64];
                var xb=x.ToByteArray(true,true);var yb=y.ToByteArray(true,true);
                xb.CopyTo(raw,32-xb.Length);yb.CopyTo(raw,64-yb.Length);
                if (!_publicKey.VerifyHash(hash,raw,DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || !Current()) throw new InvalidOperationException();
                return raw;
            } catch { throw new InvalidOperationException("GOOGLE_ROOT_HSM_SIGNING_DENIED_OR_UNCERTAIN"); }
        }
    }

    private JsonDocument Exchange(bool sign, byte[]? body)
    {
        var token=_authority.GetShortLivedWorkloadAccessToken();
        if (token is null || !Token.IsMatch(token)) throw new InvalidOperationException();
        using var request=new HttpRequestMessage(sign ? HttpMethod.Post : HttpMethod.Get,
            "https://cloudkms.googleapis.com/v1/"+_version+(sign ? ":asymmetricSign" : ""));
        request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
        if (body is not null) { request.Content=new ByteArrayContent(body);request.Content.Headers.ContentType=new MediaTypeHeaderValue("application/json"); }
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var response=_http.Send(request,HttpCompletionOption.ResponseHeadersRead,timeout.Token);
        if (response.StatusCode!=System.Net.HttpStatusCode.OK) throw new InvalidOperationException();
        using var stream=response.Content.ReadAsStream(timeout.Token);
        var buffer=new byte[65537];var length=0;
        while (length<buffer.Length) { var count=stream.ReadAsync(buffer.AsMemory(length),timeout.Token).AsTask().GetAwaiter().GetResult();if (count==0) break;length+=count; }
        if (length>65536) throw new InvalidOperationException();
        var document=JsonDocument.Parse(buffer.AsMemory(0,length));
        try { Unique(document.RootElement); return document; } catch { document.Dispose(); throw; }
    }

    private static void Unique(JsonElement e)
    {
        if (e.ValueKind==JsonValueKind.Object) { var names=new HashSet<string>(StringComparer.Ordinal);foreach(var p in e.EnumerateObject()) { if (!names.Add(p.Name)) throw new InvalidOperationException();Unique(p.Value); } }
        else if (e.ValueKind==JsonValueKind.Array) foreach(var p in e.EnumerateArray()) Unique(p);
    }
    private static void ValidateReceipt(byte[] bytes)
    {
        if (bytes.Length is <1 or >16384) throw new InvalidOperationException();
        using var document=JsonDocument.Parse(bytes);var p=document.RootElement;Unique(p);
        var protocol=p.GetProperty("protocol").GetString();
        var expected=new HashSet<string>(["protocol","request_id","request_digest","nonce","policy_digest","committed_at","expires_at","grant_revision"]);
        if (protocol=="imortal-root-operation-commit-v1") expected.UnionWith(["workload_digest","policy_revision"]);
        else if (protocol=="imortal-root-custody-commit-v1") expected.Add("signer_fingerprint");else throw new InvalidOperationException();
        var sorted=new SortedDictionary<string,object>(StringComparer.Ordinal);
        foreach (var item in p.EnumerateObject()) {
            if (!expected.Remove(item.Name)) throw new InvalidOperationException();
            if (item.Name is "committed_at" or "expires_at" or "grant_revision" or "policy_revision") sorted[item.Name]=item.Value.GetInt64();
            else { var value=item.Value.GetString();if (item.Name!="protocol" && (value is not { Length:64 } || value.Any(c=>!(c is >= '0' and <= '9' or >= 'a' and <= 'f')))) throw new InvalidOperationException();sorted[item.Name]=value!; }
        }
        if (expected.Count!=0 || !JsonSerializer.SerializeToUtf8Bytes(sorted).AsSpan().SequenceEqual(bytes)) throw new InvalidOperationException();
        var issued=p.GetProperty("committed_at").GetInt64();var expiry=p.GetProperty("expires_at").GetInt64();
        if (issued<0 || expiry<=issued || expiry-issued>120 || p.GetProperty("grant_revision").GetInt64()<1 ||
            (p.TryGetProperty("policy_revision",out var revision) && revision.GetInt64()<1)) throw new InvalidOperationException();
    }
    private static uint Crc32C(ReadOnlySpan<byte> data)
    {
        uint crc=0xffffffff;foreach(var b in data) { crc^=b;for(var i=0;i<8;i++) crc=(crc>>1)^((crc&1)!=0 ? 0x82f63b78u : 0u); }return crc^0xffffffff;
    }
    public void Dispose() { lock (_lock) { _publicKey.Dispose();_http.Dispose(); } }
}
