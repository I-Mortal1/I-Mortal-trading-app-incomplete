using System.Security.Cryptography;

namespace IMortal.NativeDeviceSession.Server;

// Protected host data only. Never send this record to a database or browser as JSON.
public sealed record NativeChallengeRecord(string ChallengeId,string TokenDigest,NativeLoginIdentity Account,
    RegisteredNativeDevice Device,string AgentId,string NativeNonce,string SessionId,byte[] Payload,long ExpiresAt)
{
    internal NativeChallengeRecord Snapshot()
    {
        if(Payload is not {Length:>0 and <=8192}||Device is null||Device.PublicKeySpki is not {Length:>0 and <=256})
            throw new NativeSessionUnavailableException();
        return this with {Payload=Payload.ToArray(),Device=Device with {PublicKeySpki=Device.PublicKeySpki.ToArray()}};
    }
    public override string ToString()=>"NativeChallengeRecord [redacted]";
}

public interface INativeChallengeStore
{
    Task ReserveAsync(NativeChallengeRecord record,CancellationToken ct);
    Task<NativeChallengeRecord?> ConsumeAsync(string challengeId,CancellationToken ct);
    Task AbandonAsync(string challengeId,CancellationToken ct);
}

// Explicit single-process pilot implementation; not a distributed authority.
public sealed class InMemoryNativeChallengeStore(TimeProvider? clock=null):INativeChallengeStore
{
    private readonly Dictionary<string,NativeChallengeRecord> pending=new(StringComparer.Ordinal);
    private readonly object gate=new();
    private readonly TimeProvider time=clock??TimeProvider.System;
    public Task ReserveAsync(NativeChallengeRecord record,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();var snapshot=record.Snapshot();
        lock(gate)
        {
            var now=time.GetUtcNow().ToUnixTimeMilliseconds();
            foreach(var id in pending.Where(x=>x.Value.ExpiresAt<=now).Select(x=>x.Key).ToArray())pending.Remove(id);
            if(snapshot.ExpiresAt<=now||pending.Count>=500||pending.Values.Count(x=>x.TokenDigest==snapshot.TokenDigest)>=3||!pending.TryAdd(snapshot.ChallengeId,snapshot))
                throw new NativeSessionUnavailableException();
        }
        return Task.CompletedTask;
    }
    public Task<NativeChallengeRecord?> ConsumeAsync(string challengeId,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock(gate){return Task.FromResult(pending.Remove(challengeId,out var record)?record:null);}
    }
    public Task AbandonAsync(string challengeId,CancellationToken ct)
    {ct.ThrowIfCancellationRequested();lock(gate)pending.Remove(challengeId);return Task.CompletedTask;}
}
