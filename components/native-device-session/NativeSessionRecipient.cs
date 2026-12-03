using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession;

// Must encrypt as PENDING in native protected storage before returning true.
// Do not use it until a separate server activation is verified. Never retain
// the borrowed plaintext memory, log it, or return it to a WebView. Clear is CAS
// against this exact request, so failures cannot remove a newer credential.
public interface IProtectedInitialSessionStore
{
    Task<bool> StagePendingAsync(string requestDigest,string envelopeDigest,ReadOnlyMemory<byte> token,CancellationToken ct);
    Task<bool> ClearIfCurrentAsync(string requestDigest,CancellationToken ct);
}
public sealed record NativeSessionDeliveryReceipt(string RequestDigest,string EnvelopeDigest,string Acknowledgement)
{
    public override string ToString()=>"NativeSessionDeliveryReceipt [redacted]";
}

// Separate ephemeral ECDH key: never import/reuse the registered signing key.
// Channel verification and registered-device signing are native responsibilities.
// This class supplies neither a browser bridge nor a permissive TLS verifier.
public sealed class NativeSessionRecipient:IDisposable
{
    private const string RecipientProtocol="imortal-native-session-recipient-v1";
    private const string EnvelopeProtocol="imortal-native-session-envelope-v1";
    private static readonly byte[] KeyDomain=Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-TOKEN:V1\0");
    private readonly ECDiffieHellman key;
    private readonly Func<bool> currentAttestedChannel;
    private readonly TimeProvider clock;
    private readonly NativeSessionTimeWindow timeWindow;
    private readonly byte[] request;
    private readonly string requestDigest;
    private readonly long expiresAt;
    private int used,disposed;
    private static readonly JsonSerializerOptions JsonOptions=new(){Encoder=JavaScriptEncoder.UnsafeRelaxedJsonEscaping};

    public NativeSessionRecipient(IReadOnlyDictionary<string,string> subject,string sessionCommitDigest,string deviceFingerprint,
        long expiresAt,Func<bool> currentAttestedChannel,TimeProvider? clock=null)
        :this(subject,sessionCommitDigest,deviceFingerprint,expiresAt,currentAttestedChannel,clock,
              ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256),Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))){}
    // Software-key injection is visible only to the existing test assembly.
    internal NativeSessionRecipient(IReadOnlyDictionary<string,string> subject,string sessionCommitDigest,string deviceFingerprint,
        long expiresAt,Func<bool> currentAttestedChannel,TimeProvider? clock,ECDiffieHellman key,string nonce)
    {
        this.key=key;this.currentAttestedChannel=currentAttestedChannel;this.clock=clock??TimeProvider.System;this.expiresAt=expiresAt;
        try
        {
            var names=new[]{"account_ref","device_ref","session_ref","grant_ref"};
            if(subject.Count!=4||names.Any(n=>!subject.ContainsKey(n))||subject.Values.Any(v=>!Hex(v))||
                !Hex(sessionCommitDigest)||!Hex(deviceFingerprint)||!Hex(nonce)||
                key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")throw new CryptographicException();
            timeWindow=new(this.clock,expiresAt);Check();
            var context=new SortedDictionary<string,string>(StringComparer.Ordinal);
            foreach(var name in names)context[name]=subject[name];
            request=Serialize(new SortedDictionary<string,object>(StringComparer.Ordinal){
                ["protocol"]=RecipientProtocol,["subject"]=context,["session_commit_digest"]=sessionCommitDigest,
                ["device_fingerprint"]=deviceFingerprint,["recipient_spki"]=Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()),
                ["recipient_nonce"]=nonce,["expires_at"]=expiresAt});
            requestDigest=Convert.ToHexStringLower(SHA256.HashData(request));
        }
        catch{key.Dispose();throw new CryptographicException("Native session recipient unavailable.");}
    }
    public byte[] GetRequestBytes(){if(Volatile.Read(ref used)!=0)throw new CryptographicException("Recipient consumed.");Check();return request.ToArray();}
    public byte[] GetDeviceProofMessage()=>Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-RECIPIENT:V1\n").Concat(GetRequestBytes()).ToArray();
    public override string ToString()=>"NativeSessionRecipient [redacted]";
    private void Check()
    {
        try{
            timeWindow.Check(()=>Volatile.Read(ref disposed)==0&&currentAttestedChannel());
            if(Volatile.Read(ref disposed)!=0)throw new CryptographicException();
        }catch{Dispose();throw new CryptographicException("Current attested native channel required.");}
    }
    private static bool Hex(string value)=>value is not null&&Regex.IsMatch(value,"^[0-9a-f]{64}$");
    internal static byte[] Serialize(object value)=>JsonSerializer.SerializeToUtf8Bytes(value,JsonOptions);
    public async Task<NativeSessionDeliveryReceipt> AcceptAsync(ReadOnlyMemory<byte> wire,IProtectedInitialSessionStore store,CancellationToken ct=default)
    {
        if(Interlocked.Exchange(ref used,1)!=0)throw new CryptographicException("Recipient consumed.");
        byte[]? shared=null,derived=null,token=null;var attempted=false;
        try
        {
            ct.ThrowIfCancellationRequested();Check();
            if(wire.Length>2048)throw new CryptographicException();
            var package=wire.ToArray();
            using var document=JsonDocument.Parse(package);var root=document.RootElement;
            var required=new HashSet<string>(new[]{"protocol","request_digest","sender_spki","nonce","ciphertext"},StringComparer.Ordinal);
            foreach(var property in root.EnumerateObject())if(!required.Remove(property.Name))throw new CryptographicException();
            if(required.Count!=0||root.GetProperty("protocol").GetString()!=EnvelopeProtocol||root.GetProperty("request_digest").GetString()!=requestDigest)throw new CryptographicException();
            var senderText=root.GetProperty("sender_spki").GetString()!;
            var senderBytes=Convert.FromBase64String(senderText);
            using var sender=ECDiffieHellman.Create();sender.ImportSubjectPublicKeyInfo(senderBytes,out var consumed);
            if(consumed!=senderBytes.Length||sender.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7"||Convert.ToBase64String(sender.ExportSubjectPublicKeyInfo())!=senderText)throw new CryptographicException();
            var nonceText=root.GetProperty("nonce").GetString()!;var ciphertextText=root.GetProperty("ciphertext").GetString()!;
            var nonce=Convert.FromBase64String(nonceText);
            var ciphertext=Convert.FromBase64String(ciphertextText);
            if(nonce.Length!=12||ciphertext.Length!=48||Convert.ToBase64String(nonce)!=nonceText||Convert.ToBase64String(ciphertext)!=ciphertextText)throw new CryptographicException();
            var header=Serialize(new SortedDictionary<string,object>(StringComparer.Ordinal){["protocol"]=EnvelopeProtocol,["request_digest"]=requestDigest,["sender_spki"]=senderText});
            shared=key.DeriveRawSecretAgreement(sender.PublicKey);
            derived=HKDF.DeriveKey(HashAlgorithmName.SHA256,shared,32,Convert.FromHexString(requestDigest),KeyDomain);
            token=new byte[32];using(var aes=new AesGcm(derived,16))aes.Decrypt(nonce,ciphertext.AsSpan(0,32),ciphertext.AsSpan(32,16),token,header);
            var canonicalEnvelope=Serialize(new SortedDictionary<string,object>(StringComparer.Ordinal){["protocol"]=EnvelopeProtocol,["request_digest"]=requestDigest,["sender_spki"]=senderText,["nonce"]=nonceText,["ciphertext"]=ciphertextText});
            var envelopeDigest=Convert.ToHexStringLower(SHA256.HashData(canonicalEnvelope));
            ct.ThrowIfCancellationRequested();Check();attempted=true;
            if(!await store.StagePendingAsync(requestDigest,envelopeDigest,token,ct))throw new CryptographicException();
            ct.ThrowIfCancellationRequested();Check();
            var message=Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-STORED:V1\n"+envelopeDigest);
            return new(requestDigest,envelopeDigest,Convert.ToBase64String(HMACSHA256.HashData(token,message)));
        }
        catch
        {
            if(attempted){try{await store.ClearIfCurrentAsync(requestDigest,CancellationToken.None);}catch{/* Uncertain native storage stays blocked; no replay. */}}
            throw new CryptographicException("Native session delivery denied or uncertain.");
        }
        finally
        {
            foreach(var secret in new[]{shared,derived,token})if(secret is not null)CryptographicOperations.ZeroMemory(secret);
            Interlocked.Exchange(ref disposed,1);timeWindow.Close();key.Dispose();
        }
    }
    public void Dispose(){Interlocked.Exchange(ref disposed,1);Interlocked.Exchange(ref used,1);timeWindow.Close();key.Dispose();}
}
