using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession;

/// <summary>Allows possession proofs only. Not a general signing oracle, grant
/// signer, transaction signer, key exporter or enrollment authorization.</summary>
public sealed class EnrollmentProofPolicy(DeviceSessionAuthority authority, TimeProvider? clock=null)
{
    private const string Domain="I-MORTAL:TRADING-DEVICE-ENROLLMENT:V1\n";
    private static readonly string[] Fields=["version","accountId","agentId","ownerDeviceId","sessionHash","keyFingerprint","nonce","issuedAt","expiresAt"];
    private readonly HashSet<string> used = new(StringComparer.Ordinal);
    private readonly object gate=new();
    private readonly TimeProvider time=clock??TimeProvider.System;
    // The native host supplies a hardware implementation and a fresh server
    // revocation/session check. Neither callback comes from webpage JSON.
    public async Task<byte[]> ProveAsync(byte[] message,
        Func<VerifiedDeviceSession,CancellationToken,Task<bool>> isActive,
        Func<VerifiedDeviceSession,byte[],CancellationToken,Task<byte[]>> hardwareSign,
        CancellationToken cancellationToken=default)
    {
        NativeSessionJitGate.RequireAccepted();
        NativeSessionJitGate.RequireRoleSeparatedAuthentication();
        var session=authority.Current??throw new CryptographicException("Authenticated native session required.");
        var prefix=Encoding.UTF8.GetBytes(Domain);
        if(message.Length<=prefix.Length || message.Length>16384 || !message.AsSpan(0,prefix.Length).SequenceEqual(prefix))
            throw new CryptographicException("Only enrollment possession proofs are allowed.");
        // Validate, sign and verify the same owned challenge across awaits.
        message=message.ToArray();
        using var document=JsonDocument.Parse(message.AsMemory(prefix.Length));var root=document.RootElement;
        var fields=root.EnumerateObject().Select(x=>x.Name).ToArray();
        if(fields.Length!=Fields.Length || fields.Distinct().Count()!=Fields.Length || fields.Except(Fields).Any())throw new CryptographicException("Invalid possession challenge.");
        string Text(string name)=>root.GetProperty(name).GetString()??"";
        var now=time.GetUtcNow().ToUnixTimeMilliseconds();var issued=root.GetProperty("issuedAt").GetInt64();var expiry=root.GetProperty("expiresAt").GetInt64();
        var nonce=Text("nonce");
        if(root.GetProperty("version").GetInt32()!=1 || Text("accountId")!=session.AccountId || Text("agentId")!=session.AgentId ||
            Text("ownerDeviceId")!=session.DeviceId || Text("keyFingerprint")!=session.Fingerprint || Text("sessionHash")!=session.EnrollmentSessionHash ||
            !Regex.IsMatch(nonce,"^[A-Za-z0-9_-]{43}$") || issued<now-60000 || issued>now+5000 || expiry<=now || expiry-issued is <1 or >60000)
            throw new CryptographicException("Possession challenge does not match the native session.");
        lock(gate) { if(used.Count>=10000 || !used.Add(session.SessionId+":"+nonce))throw new CryptographicException("Possession challenge already used or limit reached."); }
        cancellationToken.ThrowIfCancellationRequested();
        if(!ReferenceEquals(authority.Current,session) || !await isActive(session,cancellationToken))throw new CryptographicException("Native session revoked.");
        cancellationToken.ThrowIfCancellationRequested();
        if(!ReferenceEquals(authority.Current,session) || time.GetUtcNow().ToUnixTimeMilliseconds()>=expiry)
            throw new CryptographicException("Native session expired or revoked before signing.");
        var proof=await hardwareSign(session,message.ToArray(),cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        if(!ReferenceEquals(authority.Current,session) || time.GetUtcNow().ToUnixTimeMilliseconds()>=expiry || !await isActive(session,cancellationToken))
            throw new CryptographicException("Native session expired or revoked while signing.");
        cancellationToken.ThrowIfCancellationRequested();
        if(!ReferenceEquals(authority.Current,session) || time.GetUtcNow().ToUnixTimeMilliseconds()>=expiry)
            throw new CryptographicException("Native session expired or revoked during final authorization.");
        using var verifier=ECDsa.Create();verifier.ImportSubjectPublicKeyInfo(session.GetPublicKeySpki(),out _);
        if(proof.Length!=64 || !verifier.VerifyData(message,proof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new CryptographicException("Hardware proof does not match registered key.");
        return proof;
    }
}
