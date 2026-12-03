using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal fixed enrolled public-data transport. No production implementation.
// Must enforce independent authority identity/currentness, fixed endpoint,
// bounded native RPC/HTTP deadlines and cancellation. Not a model tool.
public interface IAuthenticationCurrentSnapshotReaderV2
{
    Task<byte[]> ReadCurrentAsync(byte[] exactCanonicalRequest,CancellationToken ct);
}
public sealed class FencedAuthenticationSnapshotReview
{
    public string Kind=>"fresh-snapshot-fenced-review-not-enrollment-authority";
    public AuthenticationBindingReview Review { get; }
    public long ExpiresAt { get; }
    internal FencedAuthenticationSnapshotReview(AuthenticationBindingReview review,long expiresAt){Review=review;ExpiresAt=expiresAt;}
}
public sealed class AuthenticationCurrentFence
{
    private readonly AuthenticationRequestReplayStore replay;
    private readonly IAuthenticationCurrentSnapshotReaderV2 reader;
    private readonly byte[] registryPin,trustPin;
    private readonly SemaphoreSlim inFlight;
    public AuthenticationCurrentFence(AuthenticationRequestReplayStore replay,IAuthenticationCurrentSnapshotReaderV2 reader,byte[] registrySpki,byte[] trustSpki,int maximumInflight=8)
    {
        if(maximumInflight is <1 or >32)throw new InvalidOperationException("AUTHENTICATION_CURRENT_FENCE_DENIED");
        this.replay=replay??throw new ArgumentNullException(nameof(replay));this.reader=reader??throw new ArgumentNullException(nameof(reader));
        registryPin=Copy(registrySpki,91);trustPin=Copy(trustSpki,91);
        if(registryPin.Length!=91||trustPin.Length!=91||registryPin.AsSpan().SequenceEqual(trustPin))throw new InvalidOperationException("AUTHENTICATION_CURRENT_FENCE_DENIED");
        inFlight=new SemaphoreSlim(maximumInflight,maximumInflight);
    }
    private static byte[] Copy(byte[] value,int maximum=4096)
    {if(value is null||value.Length<1||value.Length>maximum)throw new FormatException();return value.ToArray();}
    private static byte[] Canonical(Dictionary<string,string> value)=>JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,string>(value,StringComparer.Ordinal));
    private static string Digest(byte[] value)=>Convert.ToHexStringLower(SHA256.HashData(value));
    private static byte[] Decode(string value)
    {
        if(!Regex.IsMatch(value,"\\A[A-Za-z0-9_-]{2,5462}\\z",RegexOptions.CultureInvariant)||value.Length%4==1)throw new FormatException();
        var decoded=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+new string('=',(4-value.Length%4)%4));
        if(decoded.Length>4096||Convert.ToBase64String(decoded).TrimEnd('=').Replace('+','-').Replace('/','_')!=value)throw new FormatException();return decoded;
    }
    public async Task<FencedAuthenticationSnapshotReview> CompleteAsync(string id,string expectedDigest,byte[] candidateWire,byte[] snapshotWire,byte[] envelopeWire,CancellationToken ct)
    {
        // No queued wait and no replay consumption on capacity rejection.
        if(ct.IsCancellationRequested||!inFlight.Wait(0))throw new InvalidOperationException("AUTHENTICATION_CURRENT_FENCE_DENIED");
        try{return await CompleteAdmittedAsync(id,expectedDigest,candidateWire,snapshotWire,envelopeWire,ct);}
        finally{inFlight.Release();}
    }
    private async Task<FencedAuthenticationSnapshotReview> CompleteAdmittedAsync(string id,string expectedDigest,byte[] candidateWire,byte[] snapshotWire,byte[] envelopeWire,CancellationToken ct)
    {
        using var operation=CancellationTokenSource.CreateLinkedTokenSource(ct);
        operation.CancelAfter(TimeSpan.FromSeconds(5));var token=operation.Token;
        try
        {
            var started=Stopwatch.GetTimestamp();byte[]? candidate=null,snapshot=null,envelope=null;
            try{candidate=Copy(candidateWire);snapshot=Copy(snapshotWire);envelope=Copy(envelopeWire);}catch{}
            var request=await replay.ConsumeAsync(id,expectedDigest,token).WaitAsync(TimeSpan.FromSeconds(5),token);
            if(candidate is null||snapshot is null||envelope is null)throw new FormatException();
            var review=AuthenticationBindingReview.Compare(candidate,snapshot);
            var original=JsonSerializer.Deserialize<Dictionary<string,string>>(request)??throw new FormatException();
            // Bind consumed public context before any external currentness query.
            // This does not authenticate the unverified candidate/snapshot pair.
            if(original["candidate_digest"]!=Digest(candidate)||original["authority_epoch"]!=review.Snapshot["authority_epoch"]||
                original["platform"]!=review.Snapshot["platform"]||
                long.Parse(original["minimum_revision"],System.Globalization.CultureInfo.InvariantCulture)>
                long.Parse(review.Snapshot["registry_revision"],System.Globalization.CultureInfo.InvariantCulture))throw new FormatException();
            var used=new HashSet<string>(StringComparer.Ordinal){original["nonce"]};var snapshotDigest=Digest(snapshot);
            async Task<AuthenticationSnapshotSignatureCheck> Fresh()
            {
                token.ThrowIfCancellationRequested();var nonce=Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
                if(nonce==new string('0',64)||!used.Add(nonce))throw new FormatException();
                var next=new Dictionary<string,string>(original,StringComparer.Ordinal){["minimum_revision"]=review.Snapshot["registry_revision"],["nonce"]=nonce};
                var query=Canonical(next);var received=await reader.ReadCurrentAsync(query.ToArray(),token).WaitAsync(TimeSpan.FromSeconds(5),token);
                token.ThrowIfCancellationRequested();var wire=Copy(received,12288);
                using var document=JsonDocument.Parse(wire,new JsonDocumentOptions{MaxDepth=4});
                if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new FormatException();
                var properties=document.RootElement.EnumerateObject().ToArray();
                if(!properties.Select(p=>p.Name).SequenceEqual(new[]{"envelope","snapshot"})||properties.Any(p=>p.Value.ValueKind!=JsonValueKind.String))throw new FormatException();
                var response=properties.ToDictionary(p=>p.Name,p=>p.Value.GetString()!,StringComparer.Ordinal);
                if(!Canonical(response).AsSpan().SequenceEqual(wire))throw new FormatException();
                var currentSnapshot=Decode(response["snapshot"]);var currentEnvelope=Decode(response["envelope"]);
                var check=AuthenticationSnapshotSignatureCheck.Check(candidate,currentSnapshot,currentEnvelope,query,registryPin,trustPin);
                if(Digest(currentSnapshot)!=snapshotDigest)throw new FormatException();return check;
            }
            var before=await Fresh();token.ThrowIfCancellationRequested();
            var check=AuthenticationSnapshotSignatureCheck.Check(candidate,snapshot,envelope,request,registryPin,trustPin);
            var after=await Fresh();token.ThrowIfCancellationRequested();
            var expiry=Math.Min(before.ExpiresAt,Math.Min(check.ExpiresAt,after.ExpiresAt));
            if(DateTimeOffset.UtcNow.ToUnixTimeSeconds()>=expiry||Stopwatch.GetElapsedTime(started)>=TimeSpan.FromSeconds(5))throw new FormatException();
            token.ThrowIfCancellationRequested();return new(check.Review,expiry);
        }
        catch{throw new InvalidOperationException("AUTHENTICATION_CURRENT_FENCE_DENIED");}
        finally{try{operation.Cancel();}catch{/* no late provider callback may replace the fixed result/error */}}
    }
}
