using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession;

public interface IProtectedSessionActivationStore:IProtectedInitialSessionStore
{
    // Atomically promote ONLY the matching pending request AND envelope, storing
    // the verified signed assertion with the credential. Check assertion expiry
    // atomically at commit and deny expired/current-state changes. No fallback overwrite.
    Task<bool> PromoteIfPendingAsync(string requestDigest,string envelopeDigest,string activationDigest,
        ReadOnlyMemory<byte> payload,ReadOnlyMemory<byte> signature,CancellationToken ct);
    // Must not clear a newer activation or another pending credential.
    Task<bool> ClearIfActivationCurrentAsync(string requestDigest,string activationDigest,CancellationToken ct);
}
public sealed class VerifiedSessionActivation
{
    internal VerifiedSessionActivation(string account,string device,string session,long revision,string digest)
    {AccountRef=account;DeviceRef=device;SessionRef=session;Revision=revision;ActivationDigest=digest;}
    public string AccountRef {get;}
    public string DeviceRef {get;}
    public string SessionRef {get;}
    public long Revision {get;}
    public string ActivationDigest {get;}
    public override string ToString()=>"VerifiedSessionActivation [redacted]";
}

// This verifies a short-lived permission to promote native pending storage. It
// does NOT create a wallet grant, native device lease or transaction authority.
public sealed class NativeSessionActivation:IDisposable
{
    public const string Domain="I-MORTAL:NATIVE-SESSION-ACTIVATION:V1\n";
    private readonly ECDsa issuer;
    private readonly SortedDictionary<string,string> subject;
    private readonly string audience,requestDigest,envelopeDigest,sessionCommit,nativeNonce,fingerprint;
    private readonly long revision,createdAt,deadline;
    private readonly NativeSessionTimeWindow timeWindow;
    private readonly Func<bool> currentAttestedChannel;
    private readonly TimeProvider clock;
    private int used,disposed;
    private static readonly string[] Fields=["protocol","audience","subject","request_digest","envelope_digest","delivery_commit_digest","session_commit_digest","session_revision","native_nonce","issued_at","expires_at","signer_fingerprint","scope"];
    public NativeSessionActivation(byte[] pinnedIssuerSpki,string audience,IReadOnlyDictionary<string,string> subject,
        NativeSessionDeliveryReceipt receipt,string sessionCommit,long revision,Func<bool> currentAttestedChannel,TimeProvider? clock=null)
        :this(pinnedIssuerSpki,audience,subject,receipt,sessionCommit,revision,currentAttestedChannel,clock,Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))){}
    internal NativeSessionActivation(byte[] pinnedIssuerSpki,string audience,IReadOnlyDictionary<string,string> subject,
        NativeSessionDeliveryReceipt receipt,string sessionCommit,long revision,Func<bool> currentAttestedChannel,TimeProvider? clock,string nonce)
    {
        this.clock=clock??TimeProvider.System;this.currentAttestedChannel=currentAttestedChannel;
        ECDsa? candidateIssuer=null;
        try
        {
            if(!Uri.TryCreate(audience,UriKind.Absolute,out var origin)||origin.Scheme!="https"||origin.UserInfo.Length!=0||origin.GetLeftPart(UriPartial.Authority)!=audience)throw new CryptographicException();
            if(pinnedIssuerSpki is null||pinnedIssuerSpki.Length is <1 or >256||revision<1)throw new CryptographicException();
            var exactIssuer=pinnedIssuerSpki.ToArray();
            issuer=candidateIssuer=ECDsa.Create();
            issuer.ImportSubjectPublicKeyInfo(exactIssuer,out var count);
            if(count!=exactIssuer.Length||issuer.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")throw new CryptographicException();
            var names=new[]{"account_ref","device_ref","session_ref","grant_ref"};
            if(subject.Count!=4||
                !Hex(receipt.RequestDigest)||!Hex(receipt.EnvelopeDigest)||!Hex(sessionCommit)||!Hex(nonce))throw new CryptographicException();
            this.subject=new(StringComparer.Ordinal);
            foreach(var name in names)
            {
                if(!subject.TryGetValue(name,out var value)||!Hex(value))throw new CryptographicException();
                this.subject.Add(name,value);
            }
            this.audience=audience;requestDigest=receipt.RequestDigest;envelopeDigest=receipt.EnvelopeDigest;
            this.sessionCommit=sessionCommit;this.revision=revision;nativeNonce=nonce;
            fingerprint=Convert.ToHexStringLower(SHA256.HashData(exactIssuer));
            createdAt=this.clock.GetUtcNow().ToUnixTimeSeconds();deadline=checked(createdAt+60);timeWindow=new(this.clock,deadline);Check();
        }
        catch{if(Volatile.Read(ref disposed)==0)candidateIssuer?.Dispose();throw new CryptographicException("Native activation unavailable.");}
    }
    private static bool Hex(string value)=>value is not null&&Regex.IsMatch(value,"^[0-9a-f]{64}$");
    private void Check()
    {
        try{
            timeWindow.Check(()=>Volatile.Read(ref disposed)==0&&currentAttestedChannel());
            if(Volatile.Read(ref disposed)!=0)throw new CryptographicException();
        }catch{Dispose();throw new CryptographicException("Native activation time or channel unavailable.");}
    }
    public byte[] GetRequestBytes()
    {
        if(Volatile.Read(ref used)!=0)throw new CryptographicException("Activation attempt consumed.");Check();
        return NativeSessionRecipient.Serialize(new SortedDictionary<string,object>(StringComparer.Ordinal){
            ["protocol"]="imortal-native-activation-request-v1",["subject"]=subject,["request_digest"]=requestDigest,
            ["envelope_digest"]=envelopeDigest,["native_nonce"]=nativeNonce});
    }
    public override string ToString()=>"NativeSessionActivation [redacted]";
    public async Task<VerifiedSessionActivation> AcceptAsync(ReadOnlyMemory<byte> payload,ReadOnlyMemory<byte> signature,
        IProtectedSessionActivationStore store,CancellationToken ct=default)
    {
        if(payload.Length is <1 or >4096 || signature.Length!=64)
            throw new CryptographicException("Native activation denied or uncertain.");
        if(Interlocked.Exchange(ref used,1)!=0)throw new CryptographicException("Activation attempt consumed.");
        var attempted=false;string? activationDigest=null;
        try
        {
            ct.ThrowIfCancellationRequested();Check();
            if(payload.Length is <1 or >4096||signature.Length!=64)throw new CryptographicException();
            var bytes=payload.ToArray();var proof=signature.ToArray();
            var message=Encoding.ASCII.GetBytes(Domain).Concat(bytes).ToArray();
            if(!issuer.VerifyData(message,proof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new CryptographicException();
            using var doc=JsonDocument.Parse(bytes);var p=doc.RootElement;
            var fields=new HashSet<string>(Fields,StringComparer.Ordinal);
            foreach(var property in p.EnumerateObject())if(!fields.Remove(property.Name))throw new CryptographicException();
            if(fields.Count!=0)throw new CryptographicException();
            var context=p.GetProperty("subject");var names=context.EnumerateObject().Select(x=>x.Name).ToArray();
            if(names.Length!=4||names.Distinct().Count()!=4||names.Any(n=>!subject.ContainsKey(n))||subject.Any(kv=>context.GetProperty(kv.Key).GetString()!=kv.Value))throw new CryptographicException();
            var now=clock.GetUtcNow().ToUnixTimeSeconds();var issued=p.GetProperty("issued_at").GetInt64();var expires=p.GetProperty("expires_at").GetInt64();
            if(p.GetProperty("protocol").GetString()!="imortal-native-session-activation-v1"||p.GetProperty("scope").GetString()!="account-session-only"||
                p.GetProperty("audience").GetString()!=audience||p.GetProperty("request_digest").GetString()!=requestDigest||
                p.GetProperty("envelope_digest").GetString()!=envelopeDigest||p.GetProperty("session_commit_digest").GetString()!=sessionCommit||
                p.GetProperty("session_revision").GetInt64()!=revision||p.GetProperty("native_nonce").GetString()!=nativeNonce||
                p.GetProperty("signer_fingerprint").GetString()!=fingerprint||!Hex(p.GetProperty("delivery_commit_digest").GetString()!)||
                issued<createdAt||issued>now||now>=expires||expires>issued+30||expires>deadline)throw new CryptographicException();
            activationDigest=Convert.ToHexStringLower(SHA256.HashData(message.Concat(proof).ToArray()));
            Check();ct.ThrowIfCancellationRequested();
            if(clock.GetUtcNow().ToUnixTimeSeconds()>=expires)throw new CryptographicException();
            attempted=true;
            if(!await store.PromoteIfPendingAsync(requestDigest,envelopeDigest,activationDigest,bytes,proof,ct))throw new CryptographicException();
            ct.ThrowIfCancellationRequested();Check();
            if(clock.GetUtcNow().ToUnixTimeSeconds()>=expires)throw new CryptographicException();
            return new(subject["account_ref"],subject["device_ref"],subject["session_ref"],revision,activationDigest);
        }
        catch
        {
            if(attempted&&activationDigest is not null){try{await store.ClearIfActivationCurrentAsync(requestDigest,activationDigest,CancellationToken.None);}catch{/* Deny; never report uncertain promotion as success. */}}
            throw new CryptographicException("Native activation denied or uncertain.");
        }
        finally{Interlocked.Exchange(ref disposed,1);timeWindow.Close();issuer.Dispose();}
    }
    public void Dispose(){Interlocked.Exchange(ref disposed,1);Interlocked.Exchange(ref used,1);timeWindow.Close();issuer.Dispose();}
}
