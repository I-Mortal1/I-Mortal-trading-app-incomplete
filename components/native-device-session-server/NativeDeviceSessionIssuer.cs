using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IMortal.NativeDeviceSession;

namespace IMortal.NativeDeviceSession.Server;

public sealed record NativeLoginIdentity(string AccountId,DateTimeOffset ExpiresAt);
// Trusted server-side attestation/ownership registry only. Never deserialize a
// browser object into this record or treat client hardware flags as evidence.
public sealed record RegisteredNativeDevice(string AccountId,string DeviceId,Guid RegistrationId,
    byte[] PublicKeySpki,bool HardwareVerified,bool WalletOwner,bool Revoked);
public interface IRegisteredNativeDevices
{
    Task<RegisteredNativeDevice?> FindActiveAsync(string accountId,string deviceId,string agentId,CancellationToken cancellationToken);
}
public interface INativeSessionIssuerSigner
{
    bool IsAvailable { get; }
    byte[] PublicKeySpki { get; }
    Task<byte[]> SignAsync(byte[] exactMessage,CancellationToken cancellationToken);
}
public sealed class UnavailableRegisteredNativeDevices:IRegisteredNativeDevices
{
    public Task<RegisteredNativeDevice?> FindActiveAsync(string accountId,string deviceId,string agentId,CancellationToken cancellationToken)=>Task.FromResult<RegisteredNativeDevice?>(null);
}
public sealed class UnavailableNativeSessionIssuerSigner:INativeSessionIssuerSigner
{
    public bool IsAvailable=>false;
    public byte[] PublicKeySpki=>throw new NativeSessionUnavailableException();
    public Task<byte[]> SignAsync(byte[] exactMessage,CancellationToken cancellationToken)=>throw new NativeSessionUnavailableException();
}
public sealed class NativeSessionUnavailableException:InvalidOperationException;
public sealed class NativeSessionUnauthorizedException:InvalidOperationException;
public sealed record SignedNativeMessage(string PayloadBase64,string SignatureBase64);

public sealed class NativeDeviceSessionIssuer
{
    public const string RequestDomain="I-MORTAL:NATIVE-DEVICE-SESSION-REQUEST:V1\n";
    private readonly INativeChallengeStore challenges;
    private readonly object gate=new();
    private readonly Func<string,NativeLoginIdentity?> authenticate;
    private readonly IRegisteredNativeDevices devices;
    private readonly INativeSessionIssuerSigner signer;
    private readonly byte[]? issuerPublicKey;
    private readonly string? audience;
    private readonly TimeProvider clock;
    private long lastObservedTime=-1;
    public NativeDeviceSessionIssuer(Func<string,NativeLoginIdentity?> authenticate,IRegisteredNativeDevices devices,
        INativeSessionIssuerSigner signer,string? audience,TimeProvider? clock=null)
        :this(authenticate,devices,signer,audience,new InMemoryNativeChallengeStore(clock),clock){}
    public NativeDeviceSessionIssuer(Func<string,NativeLoginIdentity?> authenticate,IRegisteredNativeDevices devices,
        INativeSessionIssuerSigner signer,string? audience,INativeChallengeStore challenges,TimeProvider? clock)
    {
        this.challenges=challenges??throw new ArgumentNullException(nameof(challenges));
        this.authenticate=authenticate;this.devices=devices;this.signer=signer;this.audience=audience;this.clock=clock??TimeProvider.System;
        if(audience is not null&&(!Uri.TryCreate(audience,UriKind.Absolute,out var origin)||origin.Scheme!="https"||origin.UserInfo.Length!=0||origin.GetLeftPart(UriPartial.Authority)!=audience))throw new ArgumentException("Pinned native HTTPS audience required.");
        if(signer.IsAvailable)
        {
            var publicKey=signer.PublicKeySpki;
            if(publicKey is null||publicKey.Length>256)throw new NativeSessionUnavailableException();
            issuerPublicKey=publicKey.ToArray();
            using var key=ECDsa.Create();key.ImportSubjectPublicKeyInfo(issuerPublicKey,out var used);
            if(used!=issuerPublicKey.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7"||!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(issuerPublicKey))throw new NativeSessionUnavailableException();
        }
    }
    public async Task<SignedNativeMessage> ChallengeAsync(string credential,string deviceId,string agentId,string nativeNonce,CancellationToken ct=default)
    {
        NativeSessionJitGate.RequireAccepted();
        NativeSessionJitGate.RequireRoleSeparatedAuthentication();
        var account=Login(credential);RequireSigner();Id(deviceId);Id(agentId);
        if(nativeNonce is not {Length:43}||!Regex.IsMatch(nativeNonce,"^[A-Za-z0-9_-]{43}\\z"))throw new ArgumentException("Invalid native nonce.");
        var device=await Device(account,deviceId,agentId,ct);
        var now=Now();var expires=Math.Min(now+60000,account.ExpiresAt.ToUnixTimeMilliseconds());
        var challengeId=DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32));var sessionId=Guid.NewGuid().ToString("N");
        var payload=JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,object>(StringComparer.Ordinal){
            ["version"]=1,["audience"]=audience!,["nativeNonce"]=nativeNonce!,["challengeId"]=challengeId,
            ["nonce"]=DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)),["accountId"]=account.AccountId,
            ["agentId"]=agentId,["deviceId"]=deviceId,["sessionId"]=sessionId,["registrationId"]=device.RegistrationId.ToString("D"),
            ["publicKeySpki"]=Convert.ToBase64String(device.PublicKeySpki),["issuedAt"]=now,["expiresAt"]=expires});
        // A shared store reserves capacity before protected signing work.
        await challenges.ReserveAsync(new NativeChallengeRecord(challengeId,Digest(credential),account,device,
            agentId,nativeNonce!,sessionId,payload,expires),ct);
        try
        {
            RevalidateLogin(credential,account,expires);
            var signed=await Signed(payload,RequestDomain,ct);
            // Do not prompt a device whose enrollment changed during signing.
            var final=await Device(account,deviceId,agentId,ct);
            if(final.RegistrationId!=device.RegistrationId||!CryptographicOperations.FixedTimeEquals(final.PublicKeySpki,device.PublicKeySpki))throw new NativeSessionUnauthorizedException();
            // Recheck login after asynchronous signing; never keep the raw credential.
            RevalidateLogin(credential,account,expires);
            return signed;
        }
        catch
        {
            // Uncertain cleanup remains unavailable; never retry a reservation.
            try{await challenges.AbandonAsync(challengeId,CancellationToken.None);}catch{}
            throw;
        }
    }
    public async Task<SignedNativeMessage> CompleteAsync(string credential,string challengeId,byte[] possession,CancellationToken ct=default)
    {
        NativeSessionJitGate.RequireAccepted();
        NativeSessionJitGate.RequireRoleSeparatedAuthentication();
        var account=Login(credential);RequireSigner();
        if(challengeId is not {Length:43}||!Regex.IsMatch(challengeId,"^[A-Za-z0-9_-]{43}\\z"))throw new NativeSessionUnauthorizedException();
        // Consume every completion attempt; wrong tokens also cannot probe/reuse a challenge.
        var request=await challenges.ConsumeAsync(challengeId,ct)??throw new NativeSessionUnauthorizedException();
        if(request.ExpiresAt<=Now()||request.Account.AccountId!=account.AccountId||request.TokenDigest!=Digest(credential)||possession is not {Length:64})throw new NativeSessionUnauthorizedException();
        using var key=ECDsa.Create();key.ImportSubjectPublicKeyInfo(request.Device.PublicKeySpki,out _);
        var message=Encoding.UTF8.GetBytes(RequestDomain).Concat(request.Payload).ToArray();
        if(!key.VerifyData(message,possession,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new NativeSessionUnauthorizedException();
        var current=await Device(account,request.Device.DeviceId,request.AgentId,ct);
        if(current.RegistrationId!=request.Device.RegistrationId||!CryptographicOperations.FixedTimeEquals(current.PublicKeySpki,request.Device.PublicKeySpki))throw new NativeSessionUnauthorizedException();
        var now=Now();var expiry=Math.Min(now+60000,account.ExpiresAt.ToUnixTimeMilliseconds());
        RevalidateLogin(credential,account,expiry);
        var payload=JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,object>(StringComparer.Ordinal){
            ["version"]=1,["audience"]=audience!,["nonce"]=request.NativeNonce,["accountId"]=account.AccountId,
            ["agentId"]=request.AgentId,["deviceId"]=current.DeviceId,["sessionId"]=request.SessionId,
            ["registrationId"]=current.RegistrationId.ToString("D"),["publicKeySpki"]=Convert.ToBase64String(current.PublicKeySpki),
            ["issuedAt"]=now,["expiresAt"]=expiry,["hardwareVerified"]=true,["walletOwner"]=true});
        var signed=await Signed(payload,DeviceSessionAuthority.Domain,ct);
        RevalidateLogin(credential,account,expiry);
        if(request.ExpiresAt<=Now())throw new NativeSessionUnauthorizedException();
        // Revocation/key replacement during asynchronous signing must suppress the lease.
        var final=await Device(account,current.DeviceId,request.AgentId,ct);
        if(final.RegistrationId!=current.RegistrationId||!CryptographicOperations.FixedTimeEquals(final.PublicKeySpki,current.PublicKeySpki))throw new NativeSessionUnauthorizedException();
        RevalidateLogin(credential,account,expiry);
        if(request.ExpiresAt<=Now())throw new NativeSessionUnauthorizedException();
        return signed;
    }
    private async Task<RegisteredNativeDevice> Device(NativeLoginIdentity account,string device,string agent,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();var found=await devices.FindActiveAsync(account.AccountId,device,agent,ct);
        ct.ThrowIfCancellationRequested();
        if(found is null||found.RegistrationId==Guid.Empty||found.Revoked||!found.HardwareVerified||!found.WalletOwner||found.AccountId!=account.AccountId||found.DeviceId!=device)throw new NativeSessionUnavailableException();
        if(found.PublicKeySpki is not {Length: >0 and <=256})throw new NativeSessionUnavailableException();
        // Validate and retain one bounded snapshot from the trusted registry.
        var publicKey=found.PublicKeySpki.ToArray();
        using var key=ECDsa.Create();key.ImportSubjectPublicKeyInfo(publicKey,out var used);
        if(used!=publicKey.Length||key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")throw new NativeSessionUnavailableException();
        return found with{PublicKeySpki=publicKey};
    }
    private async Task<SignedNativeMessage> Signed(byte[] payload,string domain,CancellationToken ct)
    {
        NativeSessionJitGate.RequireRoleSeparatedAuthentication();
        ct.ThrowIfCancellationRequested();
        RequireSigner();
        var message=Encoding.UTF8.GetBytes(domain).Concat(payload).ToArray();
        // The provider receives its own message buffer; verification uses the
        // original domain/payload and the construction-time public identity.
        var signature=await signer.SignAsync(message.ToArray(),ct);
        ct.ThrowIfCancellationRequested();
        RequireSigner();
        using var key=ECDsa.Create();key.ImportSubjectPublicKeyInfo(issuerPublicKey!,out _);
        if(signature.Length!=64||!key.VerifyData(message,signature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new NativeSessionUnavailableException();
        return new(Convert.ToBase64String(payload),Convert.ToBase64String(signature));
    }
    private NativeLoginIdentity Login(string token)=>token is {Length:64}&&authenticate(token) is {} account&&account.ExpiresAt.ToUnixTimeMilliseconds()>Now()?account:throw new NativeSessionUnauthorizedException();
    private void RevalidateLogin(string credential,NativeLoginIdentity original,long signedExpiry)
    {
        var current=Login(credential);
        if(current.AccountId!=original.AccountId||signedExpiry<=Now()||signedExpiry>current.ExpiresAt.ToUnixTimeMilliseconds())throw new NativeSessionUnauthorizedException();
        RequireSigner();
    }
    private void RequireSigner()
    {
        if(audience is null||issuerPublicKey is null||!signer.IsAvailable)throw new NativeSessionUnavailableException();
        var current=signer.PublicKeySpki;
        if(current is null||current.Length!=issuerPublicKey.Length||!CryptographicOperations.FixedTimeEquals(current,issuerPublicKey))throw new NativeSessionUnavailableException();
    }
    private long Now()
    {
        // Read and compare under the same lock so concurrent requests cannot
        // reorder captured timestamps. This floor is instance-local, not a
        // durable trusted-time service or protection across process restarts.
        lock(gate)
        {
            var now=clock.GetUtcNow().ToUnixTimeMilliseconds();
            if(now<0||now<lastObservedTime)throw new NativeSessionUnavailableException();
            lastObservedTime=now;
            return now;
        }
    }
    private static string Digest(string token)=>Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    private static void Id(string value){if(value is null||!Regex.IsMatch(value,"^[A-Za-z0-9_.:-]{1,160}\\z"))throw new ArgumentException("Invalid native identity.");}
}
