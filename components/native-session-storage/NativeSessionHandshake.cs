using IMortal.NativeDeviceSession;
using System.Security.Cryptography;

namespace IMortal.NativeSessionStorage;

/// <summary>Native-only, one-use delivery/activation orchestration. No transport,
/// browser credential API, key enrollment or wallet authority is supplied.</summary>
public sealed class NativeSessionHandshake : IAsyncDisposable
{
    private readonly DurableNativeSessionStore store;
    private readonly byte[] issuer;
    private readonly string audience, commit, requestDigest, deviceFingerprint;
    private readonly Dictionary<string,string> subject;
    private readonly long revision, expires;
    private readonly TimeProvider clock;
    private readonly Func<bool> currentChannel;
    private readonly SemaphoreSlim gate = new(1,1);
    private readonly CancellationTokenSource lifetime = new();
    private readonly object timeLock = new();
    private long last;
    private NativeSessionRecipient? recipient;
    private NativeSessionActivation? activation;
    private NativeSessionDeliveryReceipt? receipt;
    // 0 recipient-ready, 1 delivery busy, 2 pending, 3 activation busy,
    // 4 activated, 5 failed, 6 disposed, 7 recipient proof busy. A failed attempt never returns to ready.
    private int phase;
    private bool proofAttempted;
    private int logoutAttempted;

    public NativeSessionHandshake(DurableNativeSessionStore store, byte[] pinnedIssuerSpki,
        string audience, IReadOnlyDictionary<string,string> subject, string sessionCommitDigest,
        long sessionRevision, string deviceFingerprint, long expiresAt,
        Func<bool> currentAttestedChannel, TimeProvider? clock = null)
    {
        try
        {
            this.store=store??throw new CryptographicException(); issuer=pinnedIssuerSpki.ToArray();
            this.audience=audience;this.subject=subject.ToDictionary(x=>x.Key,x=>x.Value,StringComparer.Ordinal);
            commit=sessionCommitDigest;revision=sessionRevision;expires=expiresAt;this.deviceFingerprint=deviceFingerprint;
            this.clock=clock??TimeProvider.System;currentChannel=currentAttestedChannel??throw new CryptographicException();
            last=this.clock.GetUtcNow().ToUnixTimeSeconds();
            if (revision<1 || last<0 || expires<=last || expires-last>60) throw new CryptographicException();
            Check();
            var profile=new NativeStorageProfile(issuer,audience,this.subject["account_ref"],this.subject["device_ref"],currentChannel);
            store.RequireMatchingProfile(profile);
            if(store.Inspect().Stage!=NativeCredentialStage.Empty)throw new CryptographicException();
            recipient=new NativeSessionRecipient(this.subject,commit,deviceFingerprint,expires,currentChannel,this.clock);
            requestDigest=Convert.ToHexStringLower(SHA256.HashData(recipient.GetRequestBytes()));
            Check();
        }
        catch { recipient?.Dispose(); throw new CryptographicException("Native session handshake unavailable."); }
    }
    public override string ToString()=>"NativeSessionHandshake [redacted]";
    private void Check()
    {
        lock(timeLock)
        {
            lifetime.Token.ThrowIfCancellationRequested();
            var now=clock.GetUtcNow().ToUnixTimeSeconds();
            if(now<last || now>=expires || !currentChannel())throw new CryptographicException();
            var after=clock.GetUtcNow().ToUnixTimeSeconds();
            if(after<now || after>=expires)throw new CryptographicException();
            last=after;lifetime.Token.ThrowIfCancellationRequested();
        }
    }
    private byte[] PublicRequest(int expected,Func<byte[]> read)
    {
        if(!gate.Wait(0))throw new CryptographicException("Native handshake busy.");
        try
        {
            if(phase!=expected)throw new CryptographicException();
            try { Check();var bytes=read();Check();return bytes; }
            catch
            {
                // A lost channel or expired/rolled-back clock burns this attempt,
                // even if a later callback again reports a valid connection.
                phase=5;recipient?.Dispose();activation?.Dispose();throw;
            }
        }
        catch { throw new CryptographicException("Native handshake request unavailable."); }
        finally { gate.Release(); }
    }
    public byte[] GetRecipientRequestBytes()=>PublicRequest(0,()=>recipient!.GetRequestBytes());
    // This is a fixed purpose-separated PUBLIC possession message, not a signing
    // primitive. Actual native key use still requires the approved proof issuer.
    public byte[] GetRecipientProofMessage()=>PublicRequest(0,()=>recipient!.GetDeviceProofMessage());
    public byte[] GetActivationRequestBytes()=>PublicRequest(2,()=>activation!.GetRequestBytes());

    // No caller-supplied message or generic hardware callback. Only this
    // handshake's ephemeral recipient request can be signed, once per attempt.
    public async Task<byte[]> SignRecipientAsync(NativeRecipientSigningKey key,CancellationToken ct=default)
    {
        if(!await gate.WaitAsync(0,ct))throw new CryptographicException("Native handshake busy.");
        byte[]? proof=null;
        try
        {
            if(phase!=0 || proofAttempted)throw new CryptographicException();
            proofAttempted=true;phase=7;
            using var linked=CancellationTokenSource.CreateLinkedTokenSource(ct,lifetime.Token);
            Check();linked.Token.ThrowIfCancellationRequested();
            var suppliedPublicKey=key.PublicKey();
            if(suppliedPublicKey is null || suppliedPublicKey.Length is <1 or >256)throw new CryptographicException();
            var publicKey=suppliedPublicKey.ToArray();
            using var verifier=ECDsa.Create();verifier.ImportSubjectPublicKeyInfo(publicKey,out var count);
            if(count!=publicKey.Length || verifier.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7" ||
                !verifier.ExportSubjectPublicKeyInfo().SequenceEqual(publicKey) ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(publicKey),Convert.FromHexString(deviceFingerprint)))
                throw new CryptographicException();
            var message=recipient!.GetDeviceProofMessage();
            Check();linked.Token.ThrowIfCancellationRequested();
            proof=await key.SignAsync(message.ToArray(),linked.Token);
            Check();linked.Token.ThrowIfCancellationRequested();
            if(proof.Length!=64 || !verifier.VerifyData(message,proof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new CryptographicException();
            Check();linked.Token.ThrowIfCancellationRequested();
            var result=proof.ToArray();phase=0;return result;
        }
        catch
        {
            if(phase==7)phase=5;
            throw new CryptographicException("Native recipient proof denied or uncertain.");
        }
        finally
        {
            if(proof is not null)CryptographicOperations.ZeroMemory(proof);
            gate.Release();
        }
    }

    public async Task<NativeSessionDeliveryReceipt> AcceptDeliveryAsync(ReadOnlyMemory<byte> envelope,CancellationToken ct=default)
    {
        if(!await gate.WaitAsync(0,ct))throw new CryptographicException("Native handshake busy.");
        try
        {
            if(phase!=0)throw new CryptographicException();phase=1;
            using var linked=CancellationTokenSource.CreateLinkedTokenSource(ct,lifetime.Token);
            Check();linked.Token.ThrowIfCancellationRequested();
            if(envelope.Length is <1 or >4096)throw new CryptographicException();
            receipt=await recipient!.AcceptAsync(envelope.ToArray(),store,linked.Token);
            Check();linked.Token.ThrowIfCancellationRequested();
            activation=new NativeSessionActivation(issuer,audience,subject,receipt,commit,revision,currentChannel,clock);
            Check();phase=2;return receipt;
        }
        catch
        {
            // No overwrite/retry. Matching cleanup cannot delete a newer request.
            if(phase==1){phase=5;await ClearPending();}
            throw new CryptographicException("Native session delivery failed or uncertain.");
        }
        finally { gate.Release(); }
    }
    public async Task<VerifiedSessionActivation> AcceptActivationAsync(ReadOnlyMemory<byte> payload,ReadOnlyMemory<byte> signature,CancellationToken ct=default)
    {
        if(!await gate.WaitAsync(0,ct))throw new CryptographicException("Native handshake busy.");
        VerifiedSessionActivation? result=null;
        try
        {
            if(phase!=2)throw new CryptographicException();phase=3;
            using var linked=CancellationTokenSource.CreateLinkedTokenSource(ct,lifetime.Token);
            Check();linked.Token.ThrowIfCancellationRequested();
            if(payload.Length is <1 or >4096 || signature.Length!=64)throw new CryptographicException();
            result=await activation!.AcceptAsync(payload.ToArray(),signature.ToArray(),store,linked.Token);
            Check();linked.Token.ThrowIfCancellationRequested();phase=4;return result;
        }
        catch
        {
            if(phase==3)
            {
                phase=5;
                if(result is not null){try{await store.ClearIfActivationCurrentAsync(requestDigest,result.ActivationDigest,CancellationToken.None);}catch{}}
                await ClearPending();
            }
            throw new CryptographicException("Native session activation failed or uncertain.");
        }
        finally { gate.Release(); }
    }
    private async Task ClearPending()
    { try { await store.ClearIfCurrentAsync(requestDigest,CancellationToken.None); } catch { /* Uncertain storage remains denied. */ } }
    /// <summary>Stops this handshake before exact local session cleanup. Does
    /// not assert remote revocation; the host must perform that separately.
    /// May be invoked after disposal of a successfully activated handshake.</summary>
    public async Task<bool> LogoutLocallyAsync()
    {
        if (Interlocked.Exchange(ref logoutAttempted, 1) != 0)
            throw new CryptographicException("Native logout already attempted.");
        lifetime.Cancel();
        await gate.WaitAsync();
        try
        {
            phase=6;recipient?.Dispose();activation?.Dispose();
            using var cleanup=store.PrepareLocalLogoutForRequest(requestDigest);
            return await cleanup.CompleteAsync(CancellationToken.None);
        }
        catch { throw new CryptographicException("Native local logout failed or uncertain."); }
        finally { gate.Release(); }
    }
    public async ValueTask DisposeAsync()
    {
        lifetime.Cancel();await gate.WaitAsync();
        try
        {
            if(phase==6)return;
            if(phase!=4)await ClearPending();
            phase=6;recipient?.Dispose();activation?.Dispose();
            // An activated credential survives handshake disposal. Actual logout
            // requires server revocation plus separate exact local CAS cleanup.
        }
        finally { gate.Release(); }
    }
}
