// I_Mortal admission-service CLIENT candidate, not an authority or nonce store.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

public sealed class I_MortalSqlAdmissionClient : IAuthenticationSqlBrokerAdmissionV2
{
    private readonly I_MortalPublicExchange transport;
    private readonly SortedDictionary<string,string> scope;
    public I_MortalSqlAdmissionClient(I_MortalEnrolledPublicChannel channel,I_MortalAdmissionScope scope)
    {this.scope=(scope??throw new ArgumentNullException(nameof(scope))).Snapshot();transport=new(channel,I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(this.scope)));}
    internal static byte[] OperationWire(AuthenticationSqlBrokerOperationV2 operation)
    {
        if(operation is null || operation.Kind!="unverified-authentication-sql-operation" ||
            !I_MortalPublicWire.Hex(operation.Id) || !I_MortalPublicWire.Hex(operation.Nonce) || !I_MortalPublicWire.Hex(operation.OperationDigest))throw new FormatException();
        var value=new SortedDictionary<string,string>(StringComparer.Ordinal){["id"]=operation.Id,["nonce"]=operation.Nonce,
            ["operation"]=operation.Operation,["protocol"]="imortal-authentication-request-sql-v2"};
        if(operation.Operation=="authentication-request.reserve-v2")
        {
            var request=operation.PublicRequest;
            if(request is not {Length:>0 and <=4096} || operation.ExpiresAt is not long expires || expires<=0 || expires>9007199254740991L ||
                !I_MortalPublicWire.Hex(operation.RecordDigest!))throw new FormatException();
            var record=I_MortalPublicWire.AuthenticationRequest(request);
            if(I_MortalPublicWire.AuthenticationId(record)!=operation.Id || I_MortalPublicWire.Digest(request)!=operation.RecordDigest)throw new FormatException();
            value["request"]=I_MortalPublicWire.Encode(request);value["digest"]=operation.RecordDigest!;
            value["expires_at"]=expires.ToString(CultureInfo.InvariantCulture);
        }
        else if(operation.Operation!="authentication-request.consume-v2" || operation.PublicRequest is not null ||
            operation.RecordDigest is not null || operation.ExpiresAt is not null)throw new FormatException();
        var wire=I_MortalPublicWire.Canonical(value);
        if(I_MortalPublicWire.Digest(wire)!=operation.OperationDigest)throw new FormatException();
        return wire;
    }
    private async Task Call(string action,AuthenticationSqlBrokerOperationV2 operation,string? attempt,string? outcome,CancellationToken ct)
    {
        var receivedReply=false;
        try
        {
            ct.ThrowIfCancellationRequested();
            if((action!="current")!=(attempt is not null) || (action=="commit-outcome")!=(outcome is not null) ||
                attempt is not null && !I_MortalPublicWire.Hex(attempt) || outcome is not null && !I_MortalPublicWire.Hex(outcome))throw new FormatException();
            var op=OperationWire(operation);
            var nonce=Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));if(!I_MortalPublicWire.Hex(nonce))throw new FormatException();
            var value=new SortedDictionary<string,string>(scope,StringComparer.Ordinal){
                ["protocol"]="imortal-sql-admission-channel-candidate-v1",["action"]=action,
                ["operation"]=I_MortalPublicWire.Encode(op),["nonce"]=nonce};
            if(attempt is not null)value["attempt_id"]=attempt;
            if(outcome is not null)value["result_digest"]=outcome;
            var wire=I_MortalPublicWire.Canonical(value);
            var received=await transport.Once("authentication-sql-admission",wire,2048,ct).ConfigureAwait(false);receivedReply=true;
            var response=I_MortalPublicWire.Parse(received,2048);
            if(response.Count!=4 || response.GetValueOrDefault("protocol")!="imortal-sql-admission-channel-candidate-result-v1" ||
                response.GetValueOrDefault("nonce")!=nonce || response.GetValueOrDefault("request_digest")!=I_MortalPublicWire.Digest(wire) ||
                response.GetValueOrDefault("status")!=(action=="current"?"current":"committed"))throw new FormatException();
            // These public acknowledgments are not independently verified
            // current trust, durable burns or commit/rollback evidence. The
            // native factory and service must authenticate/prove those facts.
        }
        catch {if(receivedReply)transport.Retire();throw new InvalidOperationException("I_MORTAL_SQL_ADMISSION_DENIED_OR_UNCERTAIN");}
    }
    public Task RequireCurrentAsync(AuthenticationSqlBrokerOperationV2 operation,CancellationToken ct)=>Call("current",operation,null,null,ct);
    public Task ConsumeNonceAsync(AuthenticationSqlBrokerOperationV2 operation,string attemptId,CancellationToken ct)=>Call("consume-nonce",operation,attemptId,null,ct);
    public Task CommitOutcomeAsync(AuthenticationSqlBrokerOperationV2 operation,string attemptId,string resultDigest,CancellationToken ct)=>Call("commit-outcome",operation,attemptId,resultDigest,ct);
    public Task RecordUncertainAsync(AuthenticationSqlBrokerOperationV2 operation,string attemptId,CancellationToken ct)=>Call("record-uncertain",operation,attemptId,null,ct);
}
