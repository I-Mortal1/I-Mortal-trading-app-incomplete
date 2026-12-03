using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;

namespace IMortal.NativeDeviceSession;

public sealed record NativeRefreshCredential(string AccountId,string RefreshToken)
{
    public override string ToString()=>"NativeRefreshCredential [redacted]";
}
// Implement with native user-authenticated protected storage, not a JSON file or
// WebView localStorage. CAS rotation must be atomic; old tokens cannot be reused.
public interface INativeRefreshCredentialStore
{
    Task<NativeRefreshCredential?> UnlockAsync(CancellationToken cancellationToken);
    Task<bool> ReplaceAsync(NativeRefreshCredential expected,NativeRefreshCredential replacement,CancellationToken cancellationToken);
    // Atomic compare-and-delete: a failed/uncertain refresh may invalidate only
    // the credential it read, never a newer credential saved by another client.
    Task<bool> ClearIfCurrentAsync(NativeRefreshCredential expected,CancellationToken cancellationToken);
}

public sealed class NativeAccountSessionClient:IDisposable
{
    private readonly HttpClient http;
    private readonly DeviceSessionAuthority authority;
    private readonly INativeRefreshCredentialStore store;
    private readonly SemaphoreSlim gate=new(1,1);
    private readonly TimeProvider clock;
    private readonly CancellationTokenSource lifetime=new();
    private int stopped;
    public NativeAccountSessionClient(string allowedOrigin,DeviceSessionAuthority authority,
        INativeRefreshCredentialStore store,TimeProvider? clock=null)
    {
        // HTTPS origin and issuer metadata are not measured channel admission.
        // No approved production transport is installed. Deny before unlocking
        // credentials, touching a supplied provider or creating an HTTP handler.
        throw new CryptographicException("Protected account channel enrollment is required.");
    }
    // Explicit operator-only fixture seam. Never a production admission factory.
    internal static HttpClientHandler CreateSoftwareTestHandler()=>new(){AllowAutoRedirect=false,UseCookies=false,UseProxy=false};
    internal NativeAccountSessionClient(string allowedOrigin,DeviceSessionAuthority authority,
        INativeRefreshCredentialStore store,HttpMessageHandler handler,TimeProvider? clock=null)
    {
        var origin=new Uri(allowedOrigin,UriKind.Absolute);
        if(origin.Scheme!="https"||origin.UserInfo.Length!=0||origin.GetLeftPart(UriPartial.Authority)!=allowedOrigin||authority.AllowedOrigin!=allowedOrigin)throw new ArgumentException("Pinned HTTPS origin required.");
        http=new HttpClient(handler){BaseAddress=origin,Timeout=TimeSpan.FromSeconds(15)};
        this.authority=authority;this.store=store;this.clock=clock??TimeProvider.System;
    }
    public async Task<VerifiedDeviceSession> AuthenticateAsync(string deviceId,string agentId,
        Func<VerifiedDeviceSessionRequest,CancellationToken,Task<byte[]>> signWithRegisteredHardware,CancellationToken ct=default)
    {
        NativeSessionJitGate.RequireAccepted();
        NativeSessionJitGate.RequireRoleSeparatedAuthentication();
        using var linked=CancellationTokenSource.CreateLinkedTokenSource(ct,lifetime.Token);
        ct=linked.Token;
        ct.ThrowIfCancellationRequested();
        // Never queue a second credential rotation behind a pending hardware
        // prompt. A duplicate must not clear the first challenge/lease or send
        // an extra refresh when that first attempt completes.
        if(!await gate.WaitAsync(0,ct))throw new CryptographicException("Native authentication already active.");
        var refreshAttempted=false;var rotationPersisted=false;
        NativeRefreshCredential? previous=null;
        byte[]? proof=null;
        try
        {
            ct.ThrowIfCancellationRequested();
            authority.Logout();
            previous=await store.UnlockAsync(ct)??throw new CryptographicException("Native sign-in required.");
            if (string.IsNullOrWhiteSpace(previous.AccountId) || previous.AccountId.Length>256 ||
                previous.RefreshToken is not {Length:64} || !previous.RefreshToken.All(Uri.IsHexDigit))
                throw new CryptographicException("Invalid native stored credential.");
            ct.ThrowIfCancellationRequested();
            refreshAttempted=true;
            var refreshed=await Post<RefreshReply>("/auth/refresh",new {refreshToken=previous.RefreshToken},null,ct);
            if(refreshed.AccountId!=previous.AccountId||refreshed.RefreshToken is not {Length:64}||!refreshed.RefreshToken.All(Uri.IsHexDigit)||refreshed.ExpiresAt<=clock.GetUtcNow())throw new CryptographicException("Native refresh failed.");
            var credential=new NativeRefreshCredential(refreshed.AccountId,refreshed.RefreshToken);
            if(!await store.ReplaceAsync(previous,credential,ct))throw new CryptographicException("Native refresh rotation was not persisted.");
            rotationPersisted=true;
            // Protected persistence may block on user authentication. Do not
            // begin a new challenge after cancellation or credential expiry.
            ct.ThrowIfCancellationRequested();
            if(refreshed.ExpiresAt<=clock.GetUtcNow())throw new CryptographicException("Native refresh expired during persistence.");
            var nonce=authority.BeginChallenge();
            var challenge=await Post<SignedReply>("/auth/native/device-session/challenge",new {deviceId,agentId,nativeNonce=nonce},credential.RefreshToken,ct);
            var request=authority.VerifyRequestChallenge(Convert.FromBase64String(challenge.PayloadBase64),Convert.FromBase64String(challenge.SignatureBase64),credential.AccountId,deviceId,agentId);
            ct.ThrowIfCancellationRequested();
            proof=await signWithRegisteredHardware(request,ct);
            ct.ThrowIfCancellationRequested();
            if(proof.Length!=64||request.ExpiresAt<=clock.GetUtcNow().ToUnixTimeMilliseconds())throw new CryptographicException("Native proof expired or invalid.");
            using(var key=ECDsa.Create()){key.ImportSubjectPublicKeyInfo(request.GetPublicKeySpki(),out _);if(!key.VerifyData(request.GetMessage(),proof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new CryptographicException("Native proof key mismatch.");}
            var lease=await Post<SignedReply>("/auth/native/device-session/complete",new {challengeId=request.ChallengeId,signatureBase64=Convert.ToBase64String(proof)},credential.RefreshToken,ct);
            ct.ThrowIfCancellationRequested();
            var session=authority.Accept(Convert.FromBase64String(lease.PayloadBase64),Convert.FromBase64String(lease.SignatureBase64));
            if(session.AccountId!=request.AccountId||session.AgentId!=request.AgentId||session.DeviceId!=request.DeviceId||session.SessionId!=request.SessionId||session.RegistrationId!=request.RegistrationId||!CryptographicOperations.FixedTimeEquals(session.GetPublicKeySpki(),request.GetPublicKeySpki()))throw new CryptographicException("Native session binding changed.");
            ct.ThrowIfCancellationRequested();
            return session;
        }
        catch
        {
            authority.Logout();
            // A server may have rotated the old credential even if a response was
            // lost. Do not silently reuse it or perform automatic refresh retries.
            if(refreshAttempted&&!rotationPersisted&&previous is not null)
            {
                try { await store.ClearIfCurrentAsync(previous,CancellationToken.None); }
                catch { /* Cleanup uncertainty must not expose provider diagnostics. */ }
            }
            throw new CryptographicException("Native authentication denied or uncertain.");
        }
        finally{if(proof is not null)CryptographicOperations.ZeroMemory(proof);gate.Release();}
    }
    private async Task<T> Post<T>(string path,object value,string? bearer,CancellationToken ct)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromSeconds(15));ct=deadline.Token;
        using var request=new HttpRequestMessage(HttpMethod.Post,path){Content=JsonContent.Create(value)};
        if(bearer is not null)request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",bearer);
        using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        if(!response.IsSuccessStatusCode)throw new HttpRequestException("Native account service did not authorize this request.");
        await using var body=await response.Content.ReadAsStreamAsync(ct);
        using var limited=new MemoryStream();var buffer=new byte[1024];int count;
        while((count=await body.ReadAsync(buffer,ct))>0){if(limited.Length+count>16384)throw new CryptographicException("Native account response exceeded its limit.");limited.Write(buffer,0,count);}
        var wire=limited.ToArray();
        using var document=JsonDocument.Parse(wire,new JsonDocumentOptions{MaxDepth=4});
        var expected=typeof(T)==typeof(RefreshReply)?new[]{"AccountId","RefreshToken","ExpiresAt"}:
            typeof(T)==typeof(SignedReply)?new[]{"PayloadBase64","SignatureBase64"}:throw new CryptographicException("Unsupported native reply type.");
        var allowed=typeof(T)==typeof(RefreshReply)?expected.Append("DisplayName").ToArray():expected;
        var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new CryptographicException("Invalid native account response.");
        foreach(var property in document.RootElement.EnumerateObject())
            if(!allowed.Contains(property.Name,StringComparer.OrdinalIgnoreCase)||!names.Add(property.Name)||property.Value.ValueKind!=JsonValueKind.String)
                throw new CryptographicException("Ambiguous native account response.");
        if(expected.Any(name=>!names.Contains(name)))throw new CryptographicException("Incomplete native account response.");
        return JsonSerializer.Deserialize<T>(wire,new JsonSerializerOptions{PropertyNameCaseInsensitive=true})??throw new CryptographicException("Invalid native account response.");
    }
    public void Dispose()
    {
        if(Interlocked.Exchange(ref stopped,1)!=0)return;
        // Cancel active and queued requests before dropping the account lease.
        // Do not dispose the gate/CTS while an operation may still release/use
        // them. No enrolled device key or persisted replacement is deleted here.
        try { lifetime.Cancel(); }
        finally { authority.Logout();http.Dispose(); }
    }
    private sealed record RefreshReply(string AccountId,string RefreshToken,DateTimeOffset ExpiresAt)
    {
        public override string ToString()=>"I_Mortal RefreshReply [redacted]";
    }
    private sealed record SignedReply(string PayloadBase64,string SignatureBase64);
}
