using System.Globalization;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal validated PUBLIC operation; never peer identity or admission evidence.
public sealed class AuthenticationSqlBrokerOperationV2
{
    private readonly byte[]? request;
    public string Kind=>"unverified-authentication-sql-operation";
    public string Operation { get; }
    public string Id { get; }
    public string Nonce { get; }
    public string OperationDigest { get; }
    public string? RecordDigest { get; }
    public long? ExpiresAt { get; }
    public byte[]? PublicRequest=>request?.ToArray();
    private AuthenticationSqlBrokerOperationV2(Dictionary<string,string> value,byte[] wire,byte[]? request,long? expiry)
    {Operation=value["operation"];Id=value["id"];Nonce=value["nonce"];OperationDigest=Convert.ToHexStringLower(SHA256.HashData(wire));RecordDigest=value.GetValueOrDefault("digest");ExpiresAt=expiry;this.request=request?.ToArray();}
    internal static byte[] Canonical(Dictionary<string,string> value)=>JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,string>(value,StringComparer.Ordinal));
    internal static string Encode(byte[] bytes)=>Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static bool Hex(string value)=>Regex.IsMatch(value,"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant);
    public static AuthenticationSqlBrokerOperationV2 Parse(byte[] input)
    {
        try
        {
            if(input is not {Length:>0 and <=8192})throw new FormatException();var wire=input.ToArray();
            using var document=JsonDocument.Parse(wire,new JsonDocumentOptions{MaxDepth=4});
            if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new FormatException();var properties=document.RootElement.EnumerateObject().ToArray();
            if(properties.Any(p=>p.Value.ValueKind!=JsonValueKind.String))throw new FormatException();
            var value=properties.ToDictionary(p=>p.Name,p=>p.Value.GetString()!,StringComparer.Ordinal);
            var reserve=value.GetValueOrDefault("operation")=="authentication-request.reserve-v2";
            var fields=reserve?new[]{"digest","expires_at","id","nonce","operation","protocol","request"}:new[]{"id","nonce","operation","protocol"};
            if(!properties.Select(p=>p.Name).SequenceEqual(fields)||!Canonical(value).AsSpan().SequenceEqual(wire)||
                value["protocol"]!="imortal-authentication-request-sql-v2"||(!reserve&&value["operation"]!="authentication-request.consume-v2")||
                !Hex(value["id"])||!Hex(value["nonce"])||value["nonce"]==new string('0',64))throw new FormatException();
            byte[]? request=null;long? expiry=null;
            if(reserve)
            {
                if(!Hex(value["digest"])||!Regex.IsMatch(value["expires_at"],"\\A[1-9][0-9]{0,15}\\z",RegexOptions.CultureInvariant)||
                    !long.TryParse(value["expires_at"],NumberStyles.None,CultureInfo.InvariantCulture,out var expiration))throw new FormatException();
                var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();if(expiration<=now||expiration>now+60)throw new FormatException();expiry=expiration;
                var encoded=value["request"];if(!Regex.IsMatch(encoded,"\\A[A-Za-z0-9_-]{2,5462}\\z",RegexOptions.CultureInvariant)||encoded.Length%4==1)throw new FormatException();
                request=Convert.FromBase64String(encoded.Replace('-','+').Replace('_','/')+new string('=',(4-encoded.Length%4)%4));
                if(request.Length>4096||Encode(request)!=encoded)throw new FormatException();var record=AuthenticationRequestReplayStore.Describe(request);
                if(record.Id!=value["id"]||record.Digest!=value["digest"])throw new FormatException();
            }
            return new(value,wire,request,expiry);
        }
        catch{throw new InvalidOperationException("AUTHENTICATION_SQL_RECEIVER_DENIED_OR_UNCERTAIN");}
    }
}
// Implement only in independently admitted native/TEE composition. These ports
// are NOT JSON flags/callback addresses. Require actual peer/workload/tenant and
// request ownership, current DB/catalog policy, revocation and lease checks.
// ConsumeNonce is independently durable and exact-operation/caller/expiry-bound;
// it never resets on SQL restore or uncertainty. No implementation is supplied.
public interface IAuthenticationSqlBrokerAdmissionV2
{
    Task RequireCurrentAsync(AuthenticationSqlBrokerOperationV2 operation,CancellationToken ct);
    Task ConsumeNonceAsync(AuthenticationSqlBrokerOperationV2 operation,string attemptId,CancellationToken ct);
    // Commit only for the exact owned attempt. Store a public result digest, not
    // request/credential contents. Neither method grants execution authority.
    Task CommitOutcomeAsync(AuthenticationSqlBrokerOperationV2 operation,string attemptId,string resultDigest,CancellationToken ct);
    // Bounded denial-only cleanup: never reset a nonce, overwrite another attempt
    // or erase a committed result. Preserve delivery uncertainty separately.
    Task RecordUncertainAsync(AuthenticationSqlBrokerOperationV2 operation,string attemptId,CancellationToken ct);
}
public interface IAuthenticationSqlNativeBackendV2
{
    Task<bool> ReserveAsync(AuthenticationSqlBrokerOperationV2 operation,CancellationToken ct);
    Task<AuthenticationRequestSqlRowV2?> ConsumeAsync(AuthenticationSqlBrokerOperationV2 operation,CancellationToken ct);
}
// Protocol dispatcher only. Does NOT implement the native IPC channel or factory.
public sealed class AuthenticationSqlBrokerReceiverV2(IAuthenticationSqlBrokerAdmissionV2 admission,IAuthenticationSqlNativeBackendV2 backend)
{
    // Logical attempts only, not native provider task/connection capacity proof.
    private readonly SemaphoreSlim capacity=new(32,32);
    private readonly ConcurrentDictionary<string,byte> active=new(StringComparer.Ordinal);
    public async Task<byte[]> HandleAsync(byte[] input,CancellationToken ct)
    {
        using var operation=CancellationTokenSource.CreateLinkedTokenSource(ct);operation.CancelAfter(TimeSpan.FromSeconds(5));var token=operation.Token;
        AuthenticationSqlBrokerOperationV2? op=null;string? attemptId=null;var nonceAttempted=false;var capacityOwned=false;var activeOwned=false;
        try
        {
            op=AuthenticationSqlBrokerOperationV2.Parse(input);token.ThrowIfCancellationRequested();
            attemptId=Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));if(attemptId==new string('0',64))throw new FormatException();
            await admission.RequireCurrentAsync(op,token).WaitAsync(TimeSpan.FromSeconds(5),token);
            token.ThrowIfCancellationRequested();
            if(!capacity.Wait(0))throw new InvalidOperationException();capacityOwned=true;
            if(!active.TryAdd(op.OperationDigest,0))throw new InvalidOperationException();activeOwned=true;
            nonceAttempted=true;
            await admission.ConsumeNonceAsync(op,attemptId,token).WaitAsync(TimeSpan.FromSeconds(5),token);
            await admission.RequireCurrentAsync(op,token).WaitAsync(TimeSpan.FromSeconds(5),token);token.ThrowIfCancellationRequested();
            var response=new Dictionary<string,string>(StringComparer.Ordinal){["id"]=op.Id,["nonce"]=op.Nonce,["operation"]=op.Operation,["protocol"]="imortal-authentication-request-sql-result-v2",["request_digest"]=op.OperationDigest};
            if(op.Operation=="authentication-request.reserve-v2")
            {
                var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();if(op.ExpiresAt is not long expiry||expiry<=now||expiry>now+60)throw new FormatException();
                var inserted=await backend.ReserveAsync(op,token).WaitAsync(TimeSpan.FromSeconds(5),token);response["status"]=inserted?"inserted":"denied";
            }
            else
            {
                var row=await backend.ConsumeAsync(op,token).WaitAsync(TimeSpan.FromSeconds(5),token);
                if(row is null)response["status"]="missing";
                else
                {
                    var record=AuthenticationRequestReplayStore.Describe(row.PublicRequest);if(record.Id!=op.Id)throw new FormatException();
                    response["status"]="consumed";response["expires_at"]=row.ExpiresAt.ToString(CultureInfo.InvariantCulture);response["request"]=AuthenticationSqlBrokerOperationV2.Encode(record.Wire);
                }
            }
            await admission.RequireCurrentAsync(op,token).WaitAsync(TimeSpan.FromSeconds(5),token);token.ThrowIfCancellationRequested();
            var result=AuthenticationSqlBrokerOperationV2.Canonical(response);var resultDigest=Convert.ToHexStringLower(SHA256.HashData(result));
            await admission.CommitOutcomeAsync(op,attemptId,resultDigest,token).WaitAsync(TimeSpan.FromSeconds(5),token);
            await admission.RequireCurrentAsync(op,token).WaitAsync(TimeSpan.FromSeconds(5),token);token.ThrowIfCancellationRequested();
            return result;
        }
        catch
        {
            if(nonceAttempted&&op is not null&&attemptId is not null)
            {
                using var cleanup=new CancellationTokenSource(TimeSpan.FromSeconds(1));
                try{await admission.RecordUncertainAsync(op,attemptId,cleanup.Token).WaitAsync(TimeSpan.FromSeconds(1),cleanup.Token);}catch{}
            }
            throw new InvalidOperationException("AUTHENTICATION_SQL_RECEIVER_DENIED_OR_UNCERTAIN");
        }
        finally
        {
            if(activeOwned&&op is not null)active.TryRemove(op.OperationDigest,out _);
            if(capacityOwned)capacity.Release();
            try{operation.Cancel();}catch{}
        }
    }
}
