using System.Data;
using System.Data.Common;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// These are trusted measured-host providers, not UI-selected callbacks. No
// implementation is supplied that approves production authority by default.
public interface INativeChallengeProtection
{
    // Stable keyed opaque tag across workers; never the account ID or an unkeyed email hash.
    byte[] AccountTag(string accountId);
    byte[] Seal(NativeChallengeRecord record);
    NativeChallengeRecord Open(string challengeId,byte[] ciphertext);
}
public interface INativeChallengeJournal
{
    Task CheckAsync(CancellationToken ct);
    // Independently durable, unique pending reservation bound to exact ciphertext and expiry.
    Task BeginAsync(string id,string ciphertextDigest,long expiresAt,CancellationToken ct);
    Task PublishAsync(string id,string ciphertextDigest,CancellationToken ct);
    // Atomic one-time transition from published to consumed, independent of SQL restore.
    Task ConsumeAsync(string id,string ciphertextDigest,CancellationToken ct);
    Task AbandonAsync(string id,CancellationToken ct);
}
public interface INativeChallengeSqlConnector
{
    // Fresh owned connection: bounded connect, pinned TLS/database identity,
    // least-privilege runtime role/schema verification, no ambient transaction.
    Task<DbConnection> OpenVerifiedAsync(CancellationToken ct);
}

// SQL coordinates workers; it is not the authority for replay or plaintext release.
// The independent journal and AEAD codec must run in the approved TEE composition.
public sealed class PostgresNativeChallengeStore(INativeChallengeSqlConnector connector,
    INativeChallengeProtection protection,INativeChallengeJournal journal,TimeProvider? clock=null):INativeChallengeStore
{
    private readonly TimeProvider time=clock??TimeProvider.System;
    private readonly object timeGate=new();
    private long lastTime=-1;
    private long Now()
    {
        lock(timeGate){var now=time.GetUtcNow().ToUnixTimeMilliseconds();if(now<0||now<lastTime)throw new NativeSessionUnavailableException();return lastTime=now;}
    }
    private static void Id(string id)
    {if(id is not {Length:43}||!Regex.IsMatch(id,"^[A-Za-z0-9_-]{43}\\z"))throw new NativeSessionUnavailableException();}
    private void Validate(NativeChallengeRecord r)
    {
        Id(r.ChallengeId);
        if(r.TokenDigest is not {Length:64}||!Regex.IsMatch(r.TokenDigest,"^[0-9a-f]{64}\\z")||
            r.Device.RegistrationId==Guid.Empty||r.Device.AccountId!=r.Account.AccountId||
            r.Device.Revoked||!r.Device.HardwareVerified||!r.Device.WalletOwner||
            r.Payload is not {Length:>0 and <=8192}||r.Device.PublicKeySpki is not {Length:>0 and <=256}||
            r.ExpiresAt<=Now()||r.ExpiresAt>Now()+60000)throw new NativeSessionUnavailableException();
    }
    private async Task<object?> Query(string statement,CancellationToken ct,params (string,DbType,object)[] values)
    {
        await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
        await using var connection=await connector.OpenVerifiedAsync(ct);
        if(connection.State!=ConnectionState.Open)throw new NativeSessionUnavailableException();
        await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
        await using var command=connection.CreateCommand();command.CommandText=statement;command.CommandTimeout=5;
        foreach(var (name,type,value) in values){var p=command.CreateParameter();p.ParameterName=name;p.DbType=type;p.Value=value;command.Parameters.Add(p);}
        var result=await command.ExecuteScalarAsync(ct);
        ct.ThrowIfCancellationRequested();await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
        return result;
    }
    public async Task ReserveAsync(NativeChallengeRecord record,CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();await journal.CheckAsync(ct);
            var snapshot=record.Snapshot();Validate(snapshot);
            var tag=protection.AccountTag(snapshot.Account.AccountId);
            if(tag is not {Length:32})throw new NativeSessionUnavailableException();
            tag=tag.ToArray();var sealedRecord=protection.Seal(snapshot).ToArray();
            if(sealedRecord.Length is <28 or >32768)throw new NativeSessionUnavailableException();
            var digest=Convert.ToHexStringLower(SHA256.HashData(sealedRecord));
            await journal.BeginAsync(snapshot.ChallengeId,digest,snapshot.ExpiresAt,ct);
            var accepted=await Query("SELECT imortal_native_challenges.reserve(@id,@account,@credential,@expires,@record)",ct,
                ("id",DbType.String,snapshot.ChallengeId),("account",DbType.Binary,tag),
                ("credential",DbType.Binary,Convert.FromHexString(snapshot.TokenDigest)),
                ("expires",DbType.Int64,snapshot.ExpiresAt),("record",DbType.Binary,sealedRecord));
            if(accepted is not true)throw new NativeSessionUnavailableException();
            await journal.PublishAsync(snapshot.ChallengeId,digest,ct);
            await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();Validate(snapshot);
        }
        catch{throw new NativeSessionUnavailableException();} // SQL outcome can be uncertain; no retry/adoption.
    }
    public async Task<NativeChallengeRecord?> ConsumeAsync(string challengeId,CancellationToken ct)
    {
        try
        {
            Id(challengeId);
            var result=await Query("SELECT imortal_native_challenges.consume(@id)",ct,("id",DbType.String,challengeId));
            if(result is null or DBNull)return null;
            if(result is not byte[] bytes||bytes.Length is <28 or >32768)throw new NativeSessionUnavailableException();
            var ciphertext=bytes.ToArray();var digest=Convert.ToHexStringLower(SHA256.HashData(ciphertext));
            await journal.ConsumeAsync(challengeId,digest,ct);
            await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
            var record=protection.Open(challengeId,ciphertext).Snapshot();
            if(record.ChallengeId!=challengeId)throw new NativeSessionUnavailableException();Validate(record);
            await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();Validate(record);return record;
        }
        catch{throw new NativeSessionUnavailableException();}
    }
    public async Task AbandonAsync(string challengeId,CancellationToken ct)
    {
        try
        {
            Id(challengeId);await journal.AbandonAsync(challengeId,ct);
            _=await Query("SELECT imortal_native_challenges.abandon(@id)",ct,("id",DbType.String,challengeId));
        }
        catch{throw new NativeSessionUnavailableException();}
    }
}
