using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal fixed admitted IPC transport only. No production implementation.
// Receiver MUST keep DB credentials TEE-side, verify schema/identity/currentness,
// enforce these two exact operations, caller scope and independent deadlines.
public interface IAuthenticationRequestSqlBrokerChannelV2
{
    Task<byte[]> ExchangeOnceAsync(byte[] exactCanonicalOperation,CancellationToken ct);
}
public interface IAuthenticationRequestSqlOperationsV2
{
    Task<bool> ReserveAsync(string id,string digest,long expiresAt,byte[] publicRequest,CancellationToken ct);
    Task<AuthenticationRequestSqlRowV2?> ConsumeAsync(string id,CancellationToken ct);
}
public sealed class AuthenticationRequestSqlRowV2
{
    private readonly byte[] wire;
    public byte[] PublicRequest=>wire.ToArray();
    public long ExpiresAt { get; }
    public AuthenticationRequestSqlRowV2(byte[] publicRequest,long expiresAt)
    {if(publicRequest is not {Length:>0 and <=4096}||expiresAt<=0||expiresAt>9007199254740991L)throw new FormatException("AUTHENTICATION_SQL_BROKER_DENIED_OR_UNCERTAIN");wire=publicRequest.ToArray();ExpiresAt=expiresAt;}
}
// Managed client holds public request metadata only, never a DbConnection,
// connection string, access token, API key or private signing material.
public sealed class NativeAuthenticationRequestSqlV2(IAuthenticationRequestSqlBrokerChannelV2 channel):IAuthenticationRequestSqlOperationsV2
{
    private readonly IAuthenticationRequestSqlBrokerChannelV2 broker=channel??throw new ArgumentNullException(nameof(channel));
    private static bool Hex(string value)=>value is not null&&Regex.IsMatch(value,"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant);
    private static string Digest(byte[] wire)=>Convert.ToHexStringLower(SHA256.HashData(wire));
    private static byte[] Canonical(Dictionary<string,string> value)=>JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,string>(value,StringComparer.Ordinal));
    private static string Encode(byte[] wire)=>Convert.ToBase64String(wire).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static byte[] Decode(string value)
    {
        if(value is null||!Regex.IsMatch(value,"\\A[A-Za-z0-9_-]{2,5462}\\z",RegexOptions.CultureInvariant)||value.Length%4==1)throw new FormatException();
        var bytes=Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+new string('=',(4-value.Length%4)%4));
        if(bytes.Length>4096||Encode(bytes)!=value)throw new FormatException();return bytes;
    }
    private async Task<Dictionary<string,string>> Exchange(string operation,Dictionary<string,string> values,CancellationToken ct)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var nonce=Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));if(nonce==new string('0',64))throw new FormatException();
            var request=new Dictionary<string,string>(values,StringComparer.Ordinal){["nonce"]=nonce,["operation"]=operation,["protocol"]="imortal-authentication-request-sql-v2"};
            var wire=Canonical(request);var digest=Digest(wire);
            var received=await broker.ExchangeOnceAsync(wire.ToArray(),deadline.Token).WaitAsync(TimeSpan.FromSeconds(5),deadline.Token);
            deadline.Token.ThrowIfCancellationRequested();
            if(received is not {Length:>0 and <=12288})throw new FormatException();var bytes=received.ToArray();
            using var document=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=4});
            if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new FormatException();
            var properties=document.RootElement.EnumerateObject().ToArray();
            if(properties.Any(p=>p.Value.ValueKind!=JsonValueKind.String))throw new FormatException();
            var response=properties.ToDictionary(p=>p.Name,p=>p.Value.GetString()!,StringComparer.Ordinal);
            var fields=operation=="authentication-request.consume-v2"&&response.GetValueOrDefault("status")=="consumed"
                ?new[]{"expires_at","id","nonce","operation","protocol","request","request_digest","status"}
                :new[]{"id","nonce","operation","protocol","request_digest","status"};
            if(!properties.Select(p=>p.Name).SequenceEqual(fields)||!Canonical(response).AsSpan().SequenceEqual(bytes)||
                response["protocol"]!="imortal-authentication-request-sql-result-v2"||response["nonce"]!=nonce||response["operation"]!=operation||
                response["id"]!=values["id"]||response["request_digest"]!=digest)throw new FormatException();
            return response;
        }
        catch{throw new InvalidOperationException("AUTHENTICATION_SQL_BROKER_DENIED_OR_UNCERTAIN");}
        finally{try{deadline.Cancel();}catch{}}
    }
    public async Task<bool> ReserveAsync(string id,string digest,long expiresAt,byte[] publicRequest,CancellationToken ct)
    {
        try
        {
            var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if(!Hex(id)||!Hex(digest)||expiresAt<=now||expiresAt>now+60||publicRequest is not {Length:>0 and <=4096})throw new FormatException();
            var record=AuthenticationRequestReplayStore.Describe(publicRequest.ToArray());
            if(record.Id!=id||record.Digest!=digest)throw new FormatException();
            var response=await Exchange("authentication-request.reserve-v2",new(){["digest"]=digest,["expires_at"]=expiresAt.ToString(System.Globalization.CultureInfo.InvariantCulture),["id"]=id,["request"]=Encode(record.Wire)},ct);
            if(response["status"] is not ("inserted" or "denied"))throw new FormatException();return response["status"]=="inserted";
        }
        catch{throw new InvalidOperationException("AUTHENTICATION_SQL_BROKER_DENIED_OR_UNCERTAIN");}
    }
    public async Task<AuthenticationRequestSqlRowV2?> ConsumeAsync(string id,CancellationToken ct)
    {
        try
        {
            if(!Hex(id))throw new FormatException();var response=await Exchange("authentication-request.consume-v2",new(){["id"]=id},ct);
            if(response["status"]=="missing")return null;
            if(response["status"]!="consumed"||!Regex.IsMatch(response["expires_at"],"\\A[1-9][0-9]{0,15}\\z",RegexOptions.CultureInvariant)||
                !long.TryParse(response["expires_at"],out var expiresAt)||expiresAt>9007199254740991L)throw new FormatException();
            var record=AuthenticationRequestReplayStore.Describe(Decode(response["request"]));if(record.Id!=id)throw new FormatException();
            return new(record.Wire,expiresAt);
        }
        catch{throw new InvalidOperationException("AUTHENTICATION_SQL_BROKER_DENIED_OR_UNCERTAIN");}
    }
}
