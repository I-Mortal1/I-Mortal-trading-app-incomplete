using System.Data;
using System.Data.Common;
using System.Security.Cryptography;

namespace IMortal.NativeDeviceSession.Server.Scaling;

public interface IAgentScalingSqlConnector
{
    // Fresh autocommit connection with pinned TLS/database identity, verified
    // schema/least-privilege function grants and no ambient transaction/pool leak.
    Task<DbConnection> OpenVerifiedAsync(CancellationToken ct);
}
public interface IAgentScalingReviewProtection
{
    // Authenticated decryption in the approved TEE. All metadata is AEAD-bound.
    AgentScalingApprovalReview Open(string fingerprint,string digest,long generation,long expiresAt,byte[] ciphertext);
}
public interface IAgentScalingNotificationJournal
{
    // Independent durable journal: approval generation/revocation, measured
    // workload/channel identity and current expiry must be checked on every call.
    Task CheckAsync(CancellationToken ct);
    // Unique by plan/review; restore/replay or a different attempt must fail.
    Task ReserveAttemptAsync(AgentScalingNotificationClaim claim,string ciphertextDigest,long expiresAt,CancellationToken ct);
    Task VerifyAttemptAsync(AgentScalingNotificationClaim claim,CancellationToken ct);
    Task CompleteAttemptAsync(AgentScalingNotificationClaim claim,string outcome,CancellationToken ct);
}
public sealed class PostgresScalingNotificationOutbox(IAgentScalingSqlConnector connector,
    IAgentScalingReviewProtection protection,IAgentScalingNotificationJournal journal,TimeProvider? clock=null):IAgentScalingNotificationOutbox
{
    readonly TimeProvider time=clock??TimeProvider.System;
    static void Digest(string value){if(value is not{Length:64}||!value.All(c=>c is >= '0' and <= '9' or >= 'a' and <= 'f'))throw new InvalidOperationException();}
    static void Claim(AgentScalingNotificationClaim c){Digest(c.PlanFingerprint);Digest(c.ReviewDigest);if(!Guid.TryParseExact(c.AttemptId,"D",out var id)||id==Guid.Empty)throw new InvalidOperationException();}
    async Task<T> Query<T>(string sql,Func<DbCommand,CancellationToken,Task<T>> execute,CancellationToken ct,params(string,DbType,object)[] parameters)
    {
        if(System.Transactions.Transaction.Current is not null)throw new InvalidOperationException("Ambient SQL transactions are not permitted.");
        await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
        await using var connection=await connector.OpenVerifiedAsync(ct);
        if(connection.State!=ConnectionState.Open)throw new InvalidOperationException();
        await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
        await using var command=connection.CreateCommand();command.CommandText=sql;command.CommandTimeout=5;
        foreach(var(name,type,value)in parameters){var p=command.CreateParameter();p.ParameterName=name;p.DbType=type;p.Value=value;command.Parameters.Add(p);}
        var result=await execute(command,ct);
        await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();return result;
    }
    sealed record Row(string Fingerprint,string Digest,long Generation,long ExpiresAt,byte[] Ciphertext);
    async Task<Row?> Read(string sql,CancellationToken ct,params(string,DbType,object)[] parameters)=>await Query(sql,async(command,token)=>{
        await using var reader=await command.ExecuteReaderAsync(CommandBehavior.SingleResult|CommandBehavior.SequentialAccess,token);
        if(!await reader.ReadAsync(token))return null;
        if(reader.FieldCount!=5)throw new InvalidOperationException();
        static string ReadTag(DbDataReader r,int index){
            using var text=r.GetTextReader(index);var chars=new char[65];var offset=0;
            while(offset<chars.Length){var n=text.Read(chars,offset,chars.Length-offset);if(n==0)break;offset+=n;}
            if(offset!=64)throw new InvalidOperationException();return new string(chars,0,64);
        }
        var fingerprint=ReadTag(reader,0);var digest=ReadTag(reader,1);var generation=reader.GetInt64(2);var expires=reader.GetInt64(3);
        using var stream=reader.GetStream(4);var buffer=new byte[65537];var offset=0;
        while(offset<buffer.Length){var n=stream.Read(buffer,offset,buffer.Length-offset);if(n==0)break;offset+=n;}
        if(offset is <28 or >65536)throw new InvalidOperationException();
        stream.Dispose();
        var row=new Row(fingerprint,digest,generation,expires,buffer[..offset]);
        Digest(row.Fingerprint);Digest(row.Digest);
        var now=time.GetUtcNow().ToUnixTimeMilliseconds();
        if(row.Generation<0||row.ExpiresAt<=now||row.ExpiresAt-now>86400000||row.Ciphertext.Length is <28 or >65536||await reader.ReadAsync(token))throw new InvalidOperationException();
        return row;
    },ct,parameters);
    public async Task<AgentScalingNotificationClaim?> ClaimOnceAsync(CancellationToken ct)
    {
        AgentScalingAdministrativeAdmission.RequireAccepted();
        try{
            var attempt=Guid.NewGuid();
            var row=await Read("SELECT * FROM imortal_scaling.claim(@attempt)",ct,("attempt",DbType.Guid,attempt));
            if(row is null)return null;
            var claim=new AgentScalingNotificationClaim(row.Fingerprint,row.Digest,attempt.ToString("D"));
            await journal.ReserveAttemptAsync(claim,Convert.ToHexStringLower(SHA256.HashData(row.Ciphertext)),row.ExpiresAt,ct);
            await journal.VerifyAttemptAsync(claim,ct);ct.ThrowIfCancellationRequested();return claim;
        }catch{throw new InvalidOperationException("Protected notification claim unavailable; reconcile without replay.");}
    }
    public async Task<AgentScalingApprovalReview> LoadAndVerifyAsync(AgentScalingNotificationClaim claim,CancellationToken ct)
    {
        AgentScalingAdministrativeAdmission.RequireAccepted();
        try{
            Claim(claim);await journal.VerifyAttemptAsync(claim,ct);
            var row=await Read("SELECT * FROM imortal_scaling.read_attempt(@plan,@attempt)",ct,("plan",DbType.String,claim.PlanFingerprint),("attempt",DbType.Guid,Guid.Parse(claim.AttemptId)))??throw new InvalidOperationException();
            if(row.Fingerprint!=claim.PlanFingerprint||row.Digest!=claim.ReviewDigest)throw new InvalidOperationException();
            var review=protection.Open(row.Fingerprint,row.Digest,row.Generation,row.ExpiresAt,row.Ciphertext);
            if(review.Plan.Fingerprint()!=row.Fingerprint||review.Digest()!=row.Digest||review.Plan.ExpectedGeneration!=row.Generation||review.ExpiresAt!=row.ExpiresAt)throw new InvalidOperationException();
            await journal.VerifyAttemptAsync(claim,ct);ct.ThrowIfCancellationRequested();return review;
        }catch{throw new InvalidOperationException("Protected notification review unavailable.");}
    }
    public async Task CheckCurrentAsync(AgentScalingNotificationClaim claim,CancellationToken ct)
    {
        // Reload sealed state too: a SQL finish/replacement or independent
        // revocation between rendering and SMTP must not pass a journal-only check.
        await LoadAndVerifyAsync(claim,ct);
    }
    async Task Finish(AgentScalingNotificationClaim claim,string outcome,CancellationToken ct)
    {
        AgentScalingAdministrativeAdmission.RequireAccepted();
        try{
            Claim(claim);await journal.CompleteAttemptAsync(claim,outcome,ct);
            var result=await Query("SELECT imortal_scaling.finish(@plan,@attempt,@outcome)",(c,t)=>c.ExecuteScalarAsync(t),ct,
                ("plan",DbType.String,claim.PlanFingerprint),("attempt",DbType.Guid,Guid.Parse(claim.AttemptId)),("outcome",DbType.String,outcome));
            if(result is not true)throw new InvalidOperationException();
        }catch{throw new InvalidOperationException("Notification finish uncertain; no resend authorized.");}
    }
    public Task MarkAcceptedAsync(AgentScalingNotificationClaim c,CancellationToken ct)=>Finish(c,"accepted",ct);
    public Task MarkUncertainAsync(AgentScalingNotificationClaim c,CancellationToken ct)=>Finish(c,"uncertain",ct);
}
