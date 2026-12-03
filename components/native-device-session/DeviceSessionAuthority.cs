using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession;

// Constructed only after verifying the pinned server's signed assertion. This is
// not attestation verification: the issuer must perform that independently.
public sealed class VerifiedDeviceSession
{
    internal VerifiedDeviceSession(string account, string agent, string device, string session,
        Guid registration, byte[] publicKey, long expiresAt)
    { AccountId=account; AgentId=agent; DeviceId=device; SessionId=session; RegistrationId=registration; PublicKeySpki=publicKey; ExpiresAt=expiresAt; }
    public string AccountId { get; }
    public string AgentId { get; }
    public string DeviceId { get; }
    public string SessionId { get; }
    public Guid RegistrationId { get; }
    internal byte[] PublicKeySpki { get; }
    public byte[] GetPublicKeySpki() => PublicKeySpki.ToArray();
    public long ExpiresAt { get; }
    public string Fingerprint => Convert.ToHexStringLower(SHA256.HashData(PublicKeySpki));
    public string EnrollmentSessionHash => Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
        new SortedDictionary<string,string>(StringComparer.Ordinal) { ["accountId"]=AccountId,["agentId"]=AgentId,["deviceId"]=DeviceId,["fingerprint"]=Fingerprint,["sessionId"]=SessionId })));
}

/// <summary>Native-only assertion consumer. No issuer key is generated here and
/// no browser cookie, wallet name or device flag can create a verified session.</summary>
public sealed class DeviceSessionAuthority : IDisposable
{
    public const string Domain = "I-MORTAL:NATIVE-DEVICE-SESSION:V1\n";
    private readonly ECDsa issuer;
    private readonly string audience;
    private readonly TimeProvider clock;
    private readonly object gate = new();
    private string? nonce;
    private long challengeExpiry;
    private VerifiedDeviceSession? current;
    private static readonly string[] Fields = ["version","audience","nonce","accountId","agentId","deviceId","sessionId","registrationId","publicKeySpki","issuedAt","expiresAt","hardwareVerified","walletOwner"];
    public DeviceSessionAuthority(byte[] pinnedIssuerSpki, string allowedOrigin, TimeProvider? clock=null)
    {
        if (!Uri.TryCreate(allowedOrigin, UriKind.Absolute, out var origin) || origin.Scheme!="https" ||
            origin.GetLeftPart(UriPartial.Authority)!=allowedOrigin || origin.UserInfo.Length!=0)
            throw new ArgumentException("Exact trusted HTTPS origin required.");
        if(pinnedIssuerSpki is null || pinnedIssuerSpki.Length is <1 or >256)
            throw new CryptographicException("Pinned P256 issuer required.");
        var exactIssuer = pinnedIssuerSpki.ToArray();
        issuer = ECDsa.Create();
        try
        {
            issuer.ImportSubjectPublicKeyInfo(exactIssuer, out var consumed);
            if(consumed!=exactIssuer.Length || issuer.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")
                throw new CryptographicException("Pinned P256 issuer required.");
        }
        catch
        {
            issuer.Dispose();
            throw;
        }
        audience=allowedOrigin;this.clock=clock??TimeProvider.System;
    }
    public string AllowedOrigin=>audience;
    public string BeginChallenge()
    {
        lock(gate) { current=null; nonce=Base64Url(RandomNumberGenerator.GetBytes(32)); challengeExpiry=Now()+60000; return nonce; }
    }
    public VerifiedDeviceSession Accept(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature)
    {
        lock(gate)
        {
            // Each response attempt consumes the challenge, including a bad signature.
            var expected=nonce;nonce=null;current=null;
            if(expected is null || Now()>=challengeExpiry || payload.Length is <1 or >8192 || signature.Length!=64)
                throw new CryptographicException("Native session challenge expired or missing.");
            // A ReadOnlySpan may still alias caller-owned mutable memory.
            var exactPayload=payload.ToArray();var exactSignature=signature.ToArray();
            var signed=Encoding.UTF8.GetBytes(Domain).Concat(exactPayload).ToArray();
            if(!issuer.VerifyData(signed,exactSignature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new CryptographicException("Invalid native session issuer signature.");
            using var document=JsonDocument.Parse(exactPayload);var root=document.RootElement;
            var names=root.EnumerateObject().Select(x=>x.Name).ToArray();
            if(names.Length!=Fields.Length || names.Distinct(StringComparer.Ordinal).Count()!=Fields.Length || names.Except(Fields,StringComparer.Ordinal).Any())
                throw new CryptographicException("Invalid native session schema.");
            string Text(string name)=>root.GetProperty(name).GetString()??throw new CryptographicException();
            string Id(string name) { var value=Text(name);if(!Regex.IsMatch(value,"^[A-Za-z0-9_.:-]{1,160}$"))throw new CryptographicException();return value; }
            var issued=root.GetProperty("issuedAt").GetInt64();var expiry=root.GetProperty("expiresAt").GetInt64();var now=Now();
            if(root.GetProperty("version").GetInt32()!=1 || Text("audience")!=audience || Text("nonce")!=expected ||
                !root.GetProperty("hardwareVerified").GetBoolean() || !root.GetProperty("walletOwner").GetBoolean() ||
                issued<now-60000 || issued>now+5000 || expiry<=now || expiry-issued is <1 or >60000 ||
                (!Guid.TryParseExact(Text("registrationId"),"D",out var registration)||registration==Guid.Empty))throw new CryptographicException("Unverified or expired native session.");
            var key=Convert.FromBase64String(Text("publicKeySpki"));
            if(key.Length is <1 or >256)throw new CryptographicException("Invalid device public key.");
            using var verifier=ECDsa.Create();verifier.ImportSubjectPublicKeyInfo(key,out var used);
            if(used!=key.Length || verifier.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")throw new CryptographicException("Invalid device public key.");
            return current=new VerifiedDeviceSession(Id("accountId"),Id("agentId"),Id("deviceId"),Id("sessionId"),registration,key,expiry);
        }
    }
    public VerifiedDeviceSessionRequest VerifyRequestChallenge(byte[] payload,byte[] signature,
        string expectedAccountId,string expectedDeviceId,string expectedAgentId)
    {
        lock(gate)
        {
            const string domain="I-MORTAL:NATIVE-DEVICE-SESSION-REQUEST:V1\n";
            if(nonce is null||Now()>=challengeExpiry||payload.Length is <1 or >8192||signature.Length!=64)
                throw new CryptographicException("Native session challenge unavailable.");
            payload=payload.ToArray();signature=signature.ToArray();
            var message=Encoding.UTF8.GetBytes(domain).Concat(payload).ToArray();
            if(!issuer.VerifyData(message,signature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new CryptographicException("Untrusted native device challenge.");
            using var document=JsonDocument.Parse(payload);var root=document.RootElement;
            string[] allowed=["version","audience","nativeNonce","challengeId","nonce","accountId","agentId","deviceId","sessionId","registrationId","publicKeySpki","issuedAt","expiresAt"];
            var names=root.EnumerateObject().Select(x=>x.Name).ToArray();
            if(names.Length!=allowed.Length||names.Distinct(StringComparer.Ordinal).Count()!=allowed.Length||names.Except(allowed,StringComparer.Ordinal).Any())throw new CryptographicException("Invalid native challenge schema.");
            string Text(string field)=>root.GetProperty(field).GetString()??"";
            var now=Now();var issued=root.GetProperty("issuedAt").GetInt64();var expiry=root.GetProperty("expiresAt").GetInt64();
            if(root.GetProperty("version").GetInt32()!=1||Text("audience")!=audience||Text("nativeNonce")!=nonce||
                Text("accountId")!=expectedAccountId||Text("deviceId")!=expectedDeviceId||Text("agentId")!=expectedAgentId||
                !Regex.IsMatch(Text("challengeId"),"^[A-Za-z0-9_-]{43}$")||!Regex.IsMatch(Text("nonce"),"^[A-Za-z0-9_-]{43}$")||
                !Regex.IsMatch(Text("sessionId"),"^[A-Za-z0-9_.:-]{1,160}$")||issued<now-60000||issued>now+5000||expiry<=now||expiry-issued is <1 or >60000||
                (!Guid.TryParseExact(Text("registrationId"),"D",out var registration)||registration==Guid.Empty))throw new CryptographicException("Native challenge binding failed.");
            var publicKey=Convert.FromBase64String(Text("publicKeySpki"));
            if(publicKey.Length is <1 or >256)throw new CryptographicException("Invalid registered device key.");
            using var verifier=ECDsa.Create();verifier.ImportSubjectPublicKeyInfo(publicKey,out var used);
            if(used!=publicKey.Length||verifier.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")throw new CryptographicException("Invalid registered device key.");
            return new VerifiedDeviceSessionRequest(Text("challengeId"),expectedAccountId,expectedAgentId,expectedDeviceId,Text("sessionId"),registration,publicKey,message,expiry);
        }
    }
    public VerifiedDeviceSession? Current { get { lock(gate) { if(current is not null&&current.ExpiresAt<=Now())current=null;return current; } } }
    public void Logout() { lock(gate) { nonce=null;current=null; } }
    private long Now()=>clock.GetUtcNow().ToUnixTimeMilliseconds();
    public void Dispose() { Logout();issuer.Dispose(); }
    public static string Base64Url(byte[] bytes)=>Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
}
