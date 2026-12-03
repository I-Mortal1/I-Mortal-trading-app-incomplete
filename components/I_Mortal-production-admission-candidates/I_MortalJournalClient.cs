// I_Mortal implementation candidate; no storage, credentials or signer.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

// This implements the public journal CLIENT port, not its durable service.
// Production selection remains unset until native channel/factory acceptance.
public sealed class I_MortalJournalClient : IAuthenticationRequestJournalV2
{
    private readonly I_MortalPublicExchange transport;
    private readonly SortedDictionary<string,string> scope;
    public I_MortalJournalClient(I_MortalEnrolledPublicChannel channel,I_MortalAdmissionScope scope)
    {this.scope=(scope??throw new ArgumentNullException(nameof(scope))).Snapshot();transport=new(channel,I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(this.scope)));}
    private async Task Call(string operation,string? id,string? digest,long? expiry,CancellationToken ct)
    {
        var receivedReply=false;
        try
        {
            ct.ThrowIfCancellationRequested();
            var wantsId=operation!="check";
            var wantsDigest=operation is "begin" or "publish" or "consume";
            var wantsExpiry=operation is "begin" or "consume";
            if(wantsId!=(id is not null) || wantsDigest!=(digest is not null) || wantsExpiry!=(expiry is not null)) throw new FormatException();
            if(id is not null && !I_MortalPublicWire.Hex(id) || digest is not null && !I_MortalPublicWire.Hex(digest) ||
                expiry is not null && (expiry<=0 || expiry>9007199254740991L)) throw new FormatException();
            var nonce=Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            if(!I_MortalPublicWire.Hex(nonce)) throw new FormatException();
            var request=new SortedDictionary<string,string>(scope,StringComparer.Ordinal) {
                ["protocol"]="imortal-authentication-journal-candidate-v1",["operation"]=operation,["nonce"]=nonce
            };
            if(id is not null) request["id"]=id;
            if(digest is not null) request["digest"]=digest;
            if(expiry is long expires) request["expires_at"]=expires.ToString(CultureInfo.InvariantCulture);
            var wire=I_MortalPublicWire.Canonical(request);
            var received=await transport.Once("authentication-journal",wire,2048,ct).ConfigureAwait(false);receivedReply=true;
            var result=I_MortalPublicWire.Parse(received,2048);
            if(result.Count!=4 || result.GetValueOrDefault("protocol")!="imortal-authentication-journal-candidate-result-v1" ||
                result.GetValueOrDefault("nonce")!=nonce || result.GetValueOrDefault("request_digest")!=I_MortalPublicWire.Digest(wire) ||
                result.GetValueOrDefault("status")!=(operation=="check"?"current":"committed")) throw new FormatException();
        }
        catch {if(receivedReply)transport.Retire();throw new InvalidOperationException("I_MORTAL_JOURNAL_DENIED_OR_UNCERTAIN");}
    }
    public Task CheckAsync(CancellationToken ct)=>Call("check",null,null,null,ct);
    public Task BeginAsync(string id,string digest,long expiresAt,CancellationToken ct)=>Call("begin",id,digest,expiresAt,ct);
    public Task PublishAsync(string id,string digest,CancellationToken ct)=>Call("publish",id,digest,null,ct);
    public Task ConsumeAsync(string id,string digest,long expiresAt,CancellationToken ct)=>Call("consume",id,digest,expiresAt,ct);
    public Task AbandonAsync(string id,CancellationToken ct)=>Call("abandon",id,null,null,ct);
}
