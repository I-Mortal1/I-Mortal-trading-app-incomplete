// I_Mortal typed SQL-channel candidate. No SQL/connection/key/credential API.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

public sealed class I_MortalAuthenticationSqlChannel : IAuthenticationRequestSqlBrokerChannelV2
{
    private readonly I_MortalPublicExchange transport;
    private readonly SortedDictionary<string,string> scope;
    private readonly bool nativeBackend;
    public I_MortalAuthenticationSqlChannel(I_MortalEnrolledPublicChannel channel,I_MortalAdmissionScope scope)
        :this(channel,scope,false){}
    internal I_MortalAuthenticationSqlChannel(I_MortalEnrolledPublicChannel channel,I_MortalAdmissionScope scope,bool nativeBackend)
    {this.scope=(scope??throw new ArgumentNullException(nameof(scope))).Snapshot();transport=new(channel,I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(this.scope)));this.nativeBackend=nativeBackend;}
    public async Task<byte[]> ExchangeOnceAsync(byte[] exactCanonicalOperation,CancellationToken ct)
    {
        var receivedReply=false;
        try
        {
            ct.ThrowIfCancellationRequested();
            if(exactCanonicalOperation is not {Length:>0 and <=8192})throw new FormatException();
            var operation=exactCanonicalOperation.ToArray();var input=I_MortalPublicWire.Parse(operation,8192);
            var reserve=input.GetValueOrDefault("operation")=="authentication-request.reserve-v2";
            var fields=reserve?new[]{"digest","expires_at","id","nonce","operation","protocol","request"}:new[]{"id","nonce","operation","protocol"};
            if(!input.Keys.SequenceEqual(fields) || input["protocol"]!="imortal-authentication-request-sql-v2" ||
                !reserve && input["operation"]!="authentication-request.consume-v2" ||
                !I_MortalPublicWire.Hex(input["id"]) || !I_MortalPublicWire.Hex(input["nonce"]))throw new FormatException();
            if(reserve)
            {
                if(!I_MortalPublicWire.Hex(input["digest"]) || !I_MortalPublicWire.Positive(input["expires_at"]))throw new FormatException();
                var request=I_MortalPublicWire.Decode(input["request"],4096);var record=I_MortalPublicWire.AuthenticationRequest(request);
                if(I_MortalPublicWire.AuthenticationId(record)!=input["id"] || I_MortalPublicWire.Digest(request)!=input["digest"])throw new FormatException();
            }
            // No local wall clock is treated as independent time. The admitted
            // native receiver must enforce actual expiry <=60s before effects.
            var outer=new SortedDictionary<string,string>(scope,StringComparer.Ordinal){
                ["protocol"]=nativeBackend?"imortal-authentication-native-db-candidate-v1":"imortal-authentication-sql-channel-candidate-v1",["request"]=I_MortalPublicWire.Encode(operation),["nonce"]=input["nonce"]};
            var wire=I_MortalPublicWire.Canonical(outer);
            var received=await transport.Once(nativeBackend?"authentication-native-database":"authentication-request-sql",wire,20000,ct).ConfigureAwait(false);receivedReply=true;
            var response=I_MortalPublicWire.Parse(received,20000);
            if(response.Count!=5 || response.GetValueOrDefault("protocol")!=(nativeBackend?"imortal-authentication-native-db-candidate-result-v1":"imortal-authentication-sql-channel-candidate-result-v1") ||
                response.GetValueOrDefault("nonce")!=input["nonce"] || response.GetValueOrDefault("request_digest")!=I_MortalPublicWire.Digest(wire) ||
                response.GetValueOrDefault("status")!="available" || !response.ContainsKey("payload"))throw new FormatException();
            var resultWire=I_MortalPublicWire.Decode(response["payload"],12288);var result=I_MortalPublicWire.Parse(resultWire,12288);
            var consumed=!reserve && result.GetValueOrDefault("status")=="consumed";
            var expected=consumed?new[]{"expires_at","id","nonce","operation","protocol","request","request_digest","status"}:
                new[]{"id","nonce","operation","protocol","request_digest","status"};
            if(!result.Keys.SequenceEqual(expected) || result["protocol"]!="imortal-authentication-request-sql-result-v2" ||
                result["id"]!=input["id"] || result["nonce"]!=input["nonce"] || result["operation"]!=input["operation"] ||
                result["request_digest"]!=I_MortalPublicWire.Digest(operation) ||
                (reserve?result["status"] is not ("inserted" or "denied"):result["status"] is not ("consumed" or "missing")))throw new FormatException();
            if(consumed)
            {
                if(!I_MortalPublicWire.Positive(result["expires_at"]))throw new FormatException();
                var request=I_MortalPublicWire.Decode(result["request"],4096);var record=I_MortalPublicWire.AuthenticationRequest(request);
                if(I_MortalPublicWire.AuthenticationId(record)!=input["id"])throw new FormatException();
            }
            // Public result only. Neither row count nor JSON is a durable
            // checkpoint, replay claim, native admission or signing grant.
            return resultWire;
        }
        catch {if(receivedReply)transport.Retire();throw new InvalidOperationException("I_MORTAL_AUTHENTICATION_SQL_DENIED_OR_UNCERTAIN");}
    }
}
