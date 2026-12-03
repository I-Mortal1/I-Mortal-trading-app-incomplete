// I_Mortal staged trusted-broker client contracts. NOT enrolled production code.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

// Implement ONLY in an independently admitted native factory. No accepting
// default, HTTP client, URL/header selector, token, key or environment resolver.
// Both calls must authenticate the enrolled peer, scope, current epoch and
// deadlines. Exchange must verify durable checkpoint/fencing evidence for
// journal results. Returned JSON alone is never proof of those properties.
// External supervision must retire blocked/late producers and their entire group.
public interface I_MortalEnrolledPublicChannel
{
    // Immutable PUBLIC fingerprint supplied by the independently admitted
    // native factory, never copied/enrolled from a request. No I/O in getter.
    // Matching this identifier is not attestation or authorization by itself.
    string EnrolledScopeDigest {get;}
    Task RequireCurrentAsync(string purpose, byte[] exactRequest, CancellationToken ct);
    Task<byte[]> ExchangeOnceAsync(string purpose, byte[] exactRequest, CancellationToken ct);
}

public sealed class I_MortalAdmissionScope
{
    private readonly SortedDictionary<string,string> values;
    public string Fingerprint {get;}
    internal SortedDictionary<string,string> Snapshot()=>new(values,StringComparer.Ordinal);
    public I_MortalAdmissionScope(string accountDigest, string deviceDigest,
        string sessionDigest, string authorityNamespace, string runtimeDigest,
        string policyDigest, string storeEpoch)
    {
        values = new(StringComparer.Ordinal) {
            ["account_digest"]=accountDigest, ["device_digest"]=deviceDigest,
            ["session_digest"]=sessionDigest, ["authority_namespace"]=authorityNamespace,
            ["runtime_digest"]=runtimeDigest, ["policy_digest"]=policyDigest,
            ["store_epoch"]=storeEpoch
        };
        foreach (var pair in values)
            if (pair.Key=="store_epoch" ? !I_MortalPublicWire.Positive(pair.Value) : !I_MortalPublicWire.Hex(pair.Value))
                throw new InvalidOperationException("I_MORTAL_PUBLIC_SCOPE_INVALID");
        Fingerprint=I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(values));
    }
}

internal static class I_MortalPublicWire
{
    internal static bool Hex(string value) => value is not null &&
        Regex.IsMatch(value,"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant) && value!=new string('0',64);
    internal static bool Positive(string value) => value is not null &&
        Regex.IsMatch(value,"\\A[1-9][0-9]{0,15}\\z",RegexOptions.CultureInvariant) &&
        long.TryParse(value,System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out var n) && n<=9007199254740991L;
    internal static byte[] Canonical(SortedDictionary<string,string> value) => JsonSerializer.SerializeToUtf8Bytes(value);
    internal static string Digest(byte[] wire) => Convert.ToHexStringLower(SHA256.HashData(wire));
    internal static string Encode(byte[] wire)=>Convert.ToBase64String(wire).TrimEnd('=').Replace('+','-').Replace('/','_');
    internal static byte[] Decode(string value,int maximum)
    {
        if(value is null || value.Length<2 || value.Length>((maximum+2)/3)*4 || value.Length%4==1 ||
            value.Any(c=>!(c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_')))throw new FormatException();
        var bytes=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+new string('=',(4-value.Length%4)%4));
        if(bytes.Length<1 || bytes.Length>maximum || Encode(bytes)!=value)throw new FormatException();
        return bytes;
    }
    internal static SortedDictionary<string,string> AuthenticationRequest(byte[] wire)
    {
        var value=Parse(wire,4096);
        if(!value.Keys.SequenceEqual(new[]{"audience","authority_epoch","candidate_digest","minimum_revision","nonce","platform","protocol","trust_epoch"}) ||
            value["audience"]!="imortal-authentication-registry" || value["protocol"]!="imortal-authentication-registry-request-v2" ||
            value["platform"] is not ("windows" or "linux" or "android" or "ios" or "macos") ||
            !Hex(value["candidate_digest"]) || !Hex(value["nonce"]) || !Positive(value["authority_epoch"]) ||
            !Positive(value["minimum_revision"]) || !Positive(value["trust_epoch"]))throw new FormatException();
        return value;
    }
    // Existing public nonce-ID domain is preserved exactly for V2 interoperability.
    internal static string AuthenticationId(SortedDictionary<string,string> value)=>
        Digest(Encoding.UTF8.GetBytes("I-MORTAL:AUTHENTICATION-REQUEST-NONCE:V2\n"+value["nonce"]));
    internal static SortedDictionary<string,string> Parse(byte[] wire,int maximum)
    {
        if (wire is not {Length:>0} || wire.Length>maximum) throw new FormatException();
        using var doc=JsonDocument.Parse(wire,new JsonDocumentOptions {MaxDepth=4});
        if (doc.RootElement.ValueKind!=JsonValueKind.Object) throw new FormatException();
        var values=new SortedDictionary<string,string>(StringComparer.Ordinal);
        foreach(var p in doc.RootElement.EnumerateObject())
            if(p.Value.ValueKind!=JsonValueKind.String || !values.TryAdd(p.Name,p.Value.GetString()!)) throw new FormatException();
        if(!Canonical(values).AsSpan().SequenceEqual(wire)) throw new FormatException();
        return values;
    }
}

// Candidate composition ONLY; never expose as an agent tool or general RPC.
internal sealed class I_MortalPublicExchange(I_MortalEnrolledPublicChannel channel,string expectedScope)
{
    private sealed class ChannelState(string scopeDigest)
    {
        internal readonly string ScopeDigest=scopeDigest;
        internal readonly SemaphoreSlim Capacity=new(8,8);
        internal readonly TaskCompletionSource<bool> Retirement=new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Retired;
    }
    // Identity-based weak keys avoid caller Equals/GetHashCode hooks and share
    // admission across both client types using the same enrolled native peer.
    private static readonly ConditionalWeakTable<I_MortalEnrolledPublicChannel,ChannelState> channels=new();
    private static string ReadEnrolledScope(I_MortalEnrolledPublicChannel channel)
    {
        try {var value=channel.EnrolledScopeDigest;if(!I_MortalPublicWire.Hex(value))throw new FormatException();return value;}
        catch {throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");}
    }
    private readonly I_MortalEnrolledPublicChannel peer=channel??throw new ArgumentNullException(nameof(channel));
    private readonly string expectedScopeDigest=I_MortalPublicWire.Hex(expectedScope)?expectedScope:throw new InvalidOperationException("I_MORTAL_PUBLIC_SCOPE_INVALID");
    private readonly ChannelState shared=channels.GetValue(channel??throw new ArgumentNullException(nameof(channel)),static key=>new ChannelState(ReadEnrolledScope(key)));
    internal void Retire(){Interlocked.Exchange(ref shared.Retired,1);shared.Retirement.TrySetResult(true);}
    private void RequireLive()
    {
        if(Volatile.Read(ref shared.Retired)!=0)throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");
        string current;
        try {current=ReadEnrolledScope(peer);} catch {Retire();throw;}
        if(current!=shared.ScopeDigest){Retire();throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");}
        if(Volatile.Read(ref shared.Retired)!=0)throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");
        // A wrong caller scope does not enroll itself or retire a legitimate peer.
        if(expectedScopeDigest!=shared.ScopeDigest)throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");
    }
    private void RequireWireScope(byte[] wire)
    {
        var frame=I_MortalPublicWire.Parse(wire,8192);
        var scope=new SortedDictionary<string,string>(StringComparer.Ordinal);
        foreach(var name in new[]{"account_digest","device_digest","session_digest","authority_namespace","runtime_digest","policy_digest","store_epoch"})
        {if(!frame.TryGetValue(name,out var value))throw new FormatException();scope.Add(name,value);}
        if(I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(scope))!=expectedScopeDigest)throw new FormatException();
    }
    private sealed class ReleaseState(ChannelState channel,CancellationTokenSource producer)
    {
        internal readonly ChannelState Channel=channel;
        internal readonly CancellationTokenSource Producer=producer;
    }
    private static void ObserveAndRelease(Task task,object? value)
    {
        // Observe completion without logging/serializing external exceptions.
        // Capacity returns only when the real producer settles. Retirement
        // remains permanent; a late result is never a new admission grant.
        var release=(ReleaseState)value!;
        try {_=task.Exception;}
        finally {try {release.Producer.Dispose();}finally {release.Channel.Capacity.Release();}}
    }
    private async Task WaitPort(Task pending,CancellationToken observer)
    {
        var winner=await Task.WhenAny(pending,shared.Retirement.Task).WaitAsync(observer).ConfigureAwait(false);
        if(!ReferenceEquals(winner,pending))throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");
        await pending.WaitAsync(observer).ConfigureAwait(false);
    }
    internal async Task<byte[]> Once(string purpose,byte[] wire,int maximum,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        RequireLive();
        if(wire is not {Length:>0 and <=8192} || !shared.Capacity.Wait(0)) throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");
        // Only trusted observation waits see caller/deadline cancellation.
        // Native callbacks get a separate source, canceled exactly once with
        // tracked async cleanup; they cannot pin the caller's Cancel thread.
        using var observation=CancellationTokenSource.CreateLinkedTokenSource(ct);
        observation.CancelAfter(TimeSpan.FromSeconds(5));var token=observation.Token;
        var producer=new CancellationTokenSource();
        var started=Stopwatch.GetTimestamp();var exact=wire.ToArray();
        Task? pending=null;Task? cleanup=null;var invoked=false;
        try
        {
            RequireWireScope(exact);RequireLive();token.ThrowIfCancellationRequested();invoked=true;
            pending=peer.RequireCurrentAsync(purpose,exact.ToArray(),producer.Token);
            await WaitPort(pending,token).ConfigureAwait(false);pending=null;
            token.ThrowIfCancellationRequested();RequireLive();
            token.ThrowIfCancellationRequested();
            var exchange=peer.ExchangeOnceAsync(purpose,exact.ToArray(),producer.Token);pending=exchange;
            await WaitPort(exchange,token).ConfigureAwait(false);
            var received=await exchange.ConfigureAwait(false);pending=null;
            token.ThrowIfCancellationRequested();RequireLive();
            if(received is not {Length:>0} || received.Length>maximum) throw new FormatException();
            var result=received.ToArray();
            token.ThrowIfCancellationRequested();
            pending=peer.RequireCurrentAsync(purpose,exact.ToArray(),producer.Token);
            await WaitPort(pending,token).ConfigureAwait(false);pending=null;
            token.ThrowIfCancellationRequested();RequireLive();
            cleanup=producer.CancelAsync();
            var remaining=TimeSpan.FromSeconds(5)-Stopwatch.GetElapsedTime(started);
            if(remaining<=TimeSpan.Zero)throw new FormatException();
            await cleanup.WaitAsync(remaining,token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();RequireLive();
            if(Stopwatch.GetElapsedTime(started)>=TimeSpan.FromSeconds(5))throw new FormatException();
            return result;
        }
        catch
        {
            if(invoked)Retire();
            throw new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN");
        }
        finally
        {
            try {cleanup??=producer.CancelAsync();}
            catch {Retire();cleanup=Task.FromException(new InvalidOperationException("I_MORTAL_PUBLIC_CHANNEL_DENIED_OR_UNCERTAIN"));}
            // Explicit enumerable avoids compiler-generated span/memory-marshal
            // helpers; the component's direct capability exclusion stays strict.
            var settled=Task.WhenAll((IEnumerable<Task>)new Task[]{pending??Task.CompletedTask,cleanup});
            var release=new ReleaseState(shared,producer);
            if(settled.IsCompleted)ObserveAndRelease(settled,release);
            else _=settled.ContinueWith(ObserveAndRelease,release,CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
        }
    }
}
