using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal PUBLIC verification, not attestation, native enrollment or JIT authority.
// Pins and exact outstanding request require separately accepted host composition.
public sealed class AuthenticationSnapshotSignatureCheck
{
    private static readonly string[] RequestFields=["audience","authority_epoch","candidate_digest","minimum_revision","nonce","platform","protocol","trust_epoch"];
    private static readonly string[] EnvelopeFields=["expires_at","issued_at","protocol","registry_signature","request_digest","snapshot_digest","trust_signature"];
    private static readonly string[] SignedFields=["expires_at","issued_at","protocol","request_digest","snapshot_digest"];
    private const string RegistryDomain="I-MORTAL:AUTHENTICATION-REGISTRY:V2\n";
    private const string TrustDomain="I-MORTAL:AUTHENTICATION-REGISTRY-TRUST:V2\n";
    private static readonly byte[] Prefix=Convert.FromHexString("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
    private static readonly BigInteger Order=new(Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),isUnsigned:true,isBigEndian:true);
    public string Kind=>"signature-checked-authentication-snapshot-not-enrollment-authority";
    public AuthenticationBindingReview Review { get; }
    public IReadOnlyDictionary<string,string> Request { get; }
    public long ExpiresAt { get; }
    private AuthenticationSnapshotSignatureCheck(AuthenticationBindingReview review,Dictionary<string,string> request,long expiry)
    {Review=review;Request=new ReadOnlyDictionary<string,string>(request);ExpiresAt=expiry;}
    private static byte[] Copy(ReadOnlySpan<byte> input,int maximum=4096)
    {if(input.Length<1||input.Length>maximum)throw new FormatException();return input.ToArray();}
    private static byte[] Canonical(Dictionary<string,string> value)=>
        JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,string>(value,StringComparer.Ordinal));
    private static Dictionary<string,string> Parse(byte[] wire,string[] fields)
    {
        using var document=JsonDocument.Parse(wire,new JsonDocumentOptions{MaxDepth=4});
        if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new FormatException();
        var properties=document.RootElement.EnumerateObject().ToArray();
        if(!properties.Select(p=>p.Name).SequenceEqual(fields)||properties.Any(p=>p.Value.ValueKind!=JsonValueKind.String))throw new FormatException();
        var value=properties.ToDictionary(p=>p.Name,p=>p.Value.GetString()!,StringComparer.Ordinal);
        if(!Canonical(value).AsSpan().SequenceEqual(wire))throw new FormatException();return value;
    }
    private static long Positive(string value)
    {
        if(!Regex.IsMatch(value,"\\A[1-9][0-9]{0,15}\\z",RegexOptions.CultureInvariant)||
            !long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out var number)||number>9007199254740991L)throw new FormatException();
        return number;
    }
    private static string Digest(byte[] value)=>Convert.ToHexStringLower(SHA256.HashData(value));
    private static ECDsa ImportPublic(byte[] value)
    {
        if(value.Length!=91||!value.AsSpan(0,27).SequenceEqual(Prefix))throw new FormatException();
        var key=ECDsa.Create(new ECParameters{Curve=ECCurve.NamedCurves.nistP256,
            Q=new ECPoint{X=value.AsSpan(27,32).ToArray(),Y=value.AsSpan(59,32).ToArray()}});
        try
        {
            if(!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(value))throw new FormatException();
            return key;
        }
        catch {key.Dispose();throw;}
    }
    private static byte[] Signature(string value)
    {
        if(!Regex.IsMatch(value,"\\A[a-f0-9]{128}\\z",RegexOptions.CultureInvariant))throw new FormatException();
        var raw=Convert.FromHexString(value);
        var r=new BigInteger(raw.AsSpan(0,32),isUnsigned:true,isBigEndian:true);
        var s=new BigInteger(raw.AsSpan(32,32),isUnsigned:true,isBigEndian:true);
        if(r<=0||r>=Order||s<=0||s>Order/2)throw new FormatException();return raw;
    }
    public static AuthenticationSnapshotSignatureCheck Check(ReadOnlySpan<byte> candidateWire,ReadOnlySpan<byte> snapshotWire,
        ReadOnlySpan<byte> envelopeWire,ReadOnlySpan<byte> requestWire,ReadOnlySpan<byte> registrySpki,ReadOnlySpan<byte> trustSpki)
    {
        try
        {
            var started=Stopwatch.GetTimestamp();var before=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var candidate=Copy(candidateWire);var snapshot=Copy(snapshotWire);var envelopeCopy=Copy(envelopeWire);var requestCopy=Copy(requestWire);
            var registryPin=Copy(registrySpki,91);var trustPin=Copy(trustSpki,91);
            var request=Parse(requestCopy,RequestFields);var envelope=Parse(envelopeCopy,EnvelopeFields);
            if(request["audience"]!="imortal-authentication-registry"||request["protocol"]!="imortal-authentication-registry-request-v2"||
                envelope["protocol"]!="imortal-authentication-registry-receipt-v2"||
                !Regex.IsMatch(request["nonce"],"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant)||request["nonce"]==new string('0',64)||
                request["candidate_digest"]!=Digest(candidate)||envelope["request_digest"]!=Digest(requestCopy)||envelope["snapshot_digest"]!=Digest(snapshot))throw new FormatException();
            Positive(request["authority_epoch"]);Positive(request["trust_epoch"]);var minimum=Positive(request["minimum_revision"]);
            var issued=Positive(envelope["issued_at"]);var expires=Positive(envelope["expires_at"]);
            if(issued>before||before-issued>5||expires<=before||expires-issued>15)throw new FormatException();
            var review=AuthenticationBindingReview.Compare(candidate,snapshot);
            if(request["authority_epoch"]!=review.Snapshot["authority_epoch"]||request["platform"]!=review.Snapshot["platform"]||
                minimum>Positive(review.Snapshot["registry_revision"])||registryPin.AsSpan().SequenceEqual(trustPin))throw new FormatException();
            var authorityFingerprints=new[]{Digest(registryPin),Digest(trustPin)};
            if(new[]{"original_fingerprint","authentication_fingerprint","transaction_approval_fingerprint","manual_fingerprint","agent_fingerprint"}
                .Any(role=>authorityFingerprints.Contains(review.Snapshot[role],StringComparer.Ordinal)))throw new FormatException();
            using var registryKey=ImportPublic(registryPin);using var trustKey=ImportPublic(trustPin);
            var payload=Encoding.UTF8.GetString(Canonical(SignedFields.ToDictionary(field=>field,field=>envelope[field],StringComparer.Ordinal)));
            if(!registryKey.VerifyData(Encoding.UTF8.GetBytes(RegistryDomain+payload),Signature(envelope["registry_signature"]),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)||
                !trustKey.VerifyData(Encoding.UTF8.GetBytes(TrustDomain+payload),Signature(envelope["trust_signature"]),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new FormatException();
            var after=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if(after<before||after-issued>5||after>=expires||Stopwatch.GetElapsedTime(started)>=TimeSpan.FromSeconds(5))throw new FormatException();
            return new(review,request,expires);
        }
        catch {throw new FormatException("AUTHENTICATION_SNAPSHOT_SIGNATURES_DENIED");}
    }
}
