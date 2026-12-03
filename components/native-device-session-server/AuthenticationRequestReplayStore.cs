using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal v2-only trusted-host ports. No implementation enrolls or grants access.
// Journal must durably fence each nonce independently of SQL restore/restart;
// begin rejects all prior IDs; consume is atomic and binds digest AND expiry;
// abandon is terminal, never resets a consumed/uncertain reservation.
public interface IAuthenticationRequestJournalV2
{
    Task CheckAsync(CancellationToken ct);
    Task BeginAsync(string id,string digest,long expiresAt,CancellationToken ct);
    Task PublishAsync(string id,string digest,CancellationToken ct);
    Task ConsumeAsync(string id,string digest,long expiresAt,CancellationToken ct);
    Task AbandonAsync(string id,CancellationToken ct);
}
public interface IAuthenticationRequestSqlConnectorV2
{
    // Fresh owned connection, pinned private TLS/database/schema/runtime role,
    // bounded connect/command and no ambient transaction. Not model-selected.
    Task<DbConnection> OpenVerifiedAsync(CancellationToken ct);
}
public sealed class AuthenticationRequestReplayStore
{
    private readonly IAuthenticationRequestSqlOperationsV2 sql;
    private readonly IAuthenticationRequestJournalV2 journal;
    public AuthenticationRequestReplayStore(IAuthenticationRequestSqlOperationsV2 sql,IAuthenticationRequestJournalV2 journal)
    {this.sql=sql??throw new ArgumentNullException(nameof(sql));this.journal=journal??throw new ArgumentNullException(nameof(journal));}
    // Compatibility surface only: generic connection execution is retired.
    public AuthenticationRequestReplayStore(IAuthenticationRequestSqlConnectorV2 connector,IAuthenticationRequestJournalV2 journal)
    {throw new InvalidOperationException("PROTECTED_NATIVE_SQL_OPERATION_ADAPTER_REQUIRED");}
    // Denial-only cleanup must not occupy the caller indefinitely. Timeout is
    // uncertain, never a reset/refund or proof that the provider stopped. Native
    // supervision must also bound providers that ignore cancellation.
    private async Task AbandonBoundedAsync(string id)
    {
        using var cleanup=new CancellationTokenSource(TimeSpan.FromSeconds(1));
        try{await journal.AbandonAsync(id,cleanup.Token).WaitAsync(TimeSpan.FromSeconds(1),cleanup.Token);}
        catch{/* Preserve denial/uncertainty without provider error details. */}
    }
    private static readonly string[] Fields=["audience","authority_epoch","candidate_digest","minimum_revision","nonce","platform","protocol","trust_epoch"];
    private readonly object clockLock=new();private long lastTime=-1;
    private long Now()
    {lock(clockLock){var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();if(now<0||now<lastTime)throw new InvalidOperationException();return lastTime=now;}}
    private static bool Hex(string value)=>Regex.IsMatch(value,"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant);
    private static bool Positive(string value)=>Regex.IsMatch(value,"\\A[1-9][0-9]{0,15}\\z",RegexOptions.CultureInvariant)&&
        long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out var n)&&n<=9007199254740991L;
    internal static (string Id,string Digest,byte[] Wire) Describe(byte[] wire)
    {
        if(wire.Length is <1 or >4096)throw new FormatException();
        using var document=JsonDocument.Parse(wire,new JsonDocumentOptions{MaxDepth=4});
        if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new FormatException();
        var properties=document.RootElement.EnumerateObject().ToArray();
        if(!properties.Select(p=>p.Name).SequenceEqual(Fields)||properties.Any(p=>p.Value.ValueKind!=JsonValueKind.String))throw new FormatException();
        var request=properties.ToDictionary(p=>p.Name,p=>p.Value.GetString()!,StringComparer.Ordinal);
        if(request["audience"]!="imortal-authentication-registry"||request["protocol"]!="imortal-authentication-registry-request-v2"||
            !Positive(request["authority_epoch"])||!Positive(request["trust_epoch"])||!Positive(request["minimum_revision"])||
            !Hex(request["candidate_digest"])||!Hex(request["nonce"])||request["nonce"]==new string('0',64)||
            request["platform"] is not ("windows" or "linux" or "android" or "ios" or "macos")||
            !JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,string>(request,StringComparer.Ordinal)).AsSpan().SequenceEqual(wire))throw new FormatException();
        var id=Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("I-MORTAL:AUTHENTICATION-REQUEST-NONCE:V2\n"+request["nonce"])));
        return(id,Convert.ToHexStringLower(SHA256.HashData(wire)),wire);
    }
    public async Task ReserveAsync(byte[] requestWire,long expiresAt,CancellationToken ct)
    {
        string? id=null;var ownsReservation=false;
        try
        {
            ct.ThrowIfCancellationRequested();if(requestWire is not {Length:>0 and <=4096})throw new FormatException();
            var record=Describe(requestWire.ToArray());id=record.Id;
            var now=Now();if(expiresAt<=now||expiresAt>now+60)throw new InvalidOperationException();
            await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
            await journal.BeginAsync(id,record.Digest,expiresAt,ct);
            // Rejected duplicates cannot abandon another pending reservation.
            // Uncertain Begin remains journal-fenced until accepted reconciliation.
            ownsReservation=true;
            await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
            if(Now()>=expiresAt)throw new InvalidOperationException();
            if(await sql.ReserveAsync(id,record.Digest,expiresAt,record.Wire.ToArray(),ct) is not true)throw new InvalidOperationException();
            await journal.CheckAsync(ct);
            ct.ThrowIfCancellationRequested();if(Now()>=expiresAt)throw new InvalidOperationException();
            await journal.PublishAsync(id,record.Digest,ct);await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
            if(Now()>=expiresAt)throw new InvalidOperationException();
        }
        catch
        {
            if(ownsReservation&&id is not null)await AbandonBoundedAsync(id);
            throw new InvalidOperationException("AUTHENTICATION_REQUEST_REPLAY_DENIED_OR_UNCERTAIN");
        }
    }
    public async Task<byte[]> ConsumeAsync(string id,string expectedDigest,CancellationToken ct)
    {
        var mayOwnConsumption=false;
        try
        {
            ct.ThrowIfCancellationRequested();if(!Hex(id)||!Hex(expectedDigest))throw new FormatException();
            Now();await journal.CheckAsync(ct);
            ct.ThrowIfCancellationRequested();
            mayOwnConsumption=true;
            var row=await sql.ConsumeAsync(id,ct);
            // Definitive losers cannot abandon the winning consumer's journal.
            // Thrown/uncertain SQL outcomes remain fail-closed.
            if(row is null){mayOwnConsumption=false;throw new InvalidOperationException();}
            var wire=row.PublicRequest;var expiresAt=row.ExpiresAt;
            var record=Describe(wire);if(record.Id!=id||expiresAt<=0)throw new FormatException();
            await journal.ConsumeAsync(id,record.Digest,expiresAt,ct);await journal.CheckAsync(ct);ct.ThrowIfCancellationRequested();
            if(record.Digest!=expectedDigest||Now()>=expiresAt)throw new InvalidOperationException();
            return record.Wire.ToArray(); // PUBLIC request only; no session or signing grant.
        }
        catch
        {
            if(mayOwnConsumption&&id is not null)await AbandonBoundedAsync(id);
            throw new InvalidOperationException("AUTHENTICATION_REQUEST_REPLAY_DENIED_OR_UNCERTAIN");
        }
    }
}
